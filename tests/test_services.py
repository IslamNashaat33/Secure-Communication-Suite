"""Integration and adversarial MITM/replay/tamper tests for TCP and HTTP services."""

from __future__ import annotations

import base64
import json
import socket
import threading
import time
import urllib.error
from datetime import timedelta
import urllib.request
from pathlib import Path

import pytest

import hashlib
import secrets
import shutil

from secure_comm import block_cipher, key_manager, public_key
from secure_comm.auth import LocalCA, PasswordAuthManager
from secure_comm.exceptions import AuthenticationError, IntegrityError, ProtocolError
from secure_comm.services import (
    SUITE_ECDHE_GCM,
    SUITE_RSA_EAX,
    SecureChannel,
    SecureHTTPClient,
    SecureHTTPService,
    SecureTCPClient,
    SecureTCPServer,
)
from secure_comm.services.protocol import (
    PROTOCOL_VERSION,
    derive_session_keys,
    recv_frame,
    send_frame,
)
from secure_comm.services.tcp_server import _handshake_transcript_digest


def test_tcp_service_ecdhe_cert_messaging_and_at_rest_file_vault(
    tmp_path: Path,
    fast_ca: LocalCA,
) -> None:
    srv_cert, srv_key, _ = fast_ca.issue_certificate("localhost", is_server=True)
    alice_cert, alice_key, _ = fast_ca.issue_certificate("alice")
    bob_cert, bob_key, bob_serial = fast_ca.issue_certificate("bob")

    storage = tmp_path / "tcp_storage"
    server = SecureTCPServer(
        ca=fast_ca,
        server_cert_pem=srv_cert,
        server_key_pem=srv_key,
        storage_dir=storage,
        vault_passphrase="server-vault-secret",
        vault_scrypt_n=1024,
    )
    server.start()
    try:
        host, port = server.server_address
        alice = SecureTCPClient()
        bob = SecureTCPClient()
        ack_a = alice.connect(
            host,
            port,
            ca_cert_pem=fast_ca.ca_cert_pem,
            suite=SUITE_ECDHE_GCM,
            auth_mode="cert",
            client_cert_pem=alice_cert,
            client_key_pem=alice_key,
        )
        ack_b = bob.connect(
            host,
            port,
            ca_cert_pem=fast_ca.ca_cert_pem,
            suite=SUITE_ECDHE_GCM,
            auth_mode="cert",
            client_cert_pem=bob_cert,
            client_key_pem=bob_key,
        )
        assert ack_a["identity"] == "alice"
        assert ack_b["identity"] == "bob"

        alice.send_message("bob", "Meet at lab 3 at 14:00")
        msgs = bob.poll_messages()
        assert len(msgs) == 1
        assert msgs[0]["from"] == "alice"
        assert msgs[0]["text"] == "Meet at lab 3 at 14:00"

        secret_doc = b"SUPER_SECRET_AT_REST_MARKER_461_CONFIDENTIAL_DATA"
        alice.upload_file("design_spec.txt", secret_doc)
        assert [f["filename"] for f in bob.list_files()] == ["design_spec.txt"]
        assert bob.download_file("design_spec.txt") == secret_doc
        # Another user must not be able to overwrite Alice's stored file.
        with pytest.raises(ProtocolError, match="another user"):
            bob.upload_file("design_spec.txt", b"overwrite attempt")
        assert alice.download_file("design_spec.txt") == secret_doc

        # Verify file on disk is actually encrypted (marker string must not appear in plain bytes).
        enc_files = list((storage / "files").glob("*.enc"))
        assert len(enc_files) == 1
        assert b"SUPER_SECRET_AT_REST_MARKER" not in enc_files[0].read_bytes()

        alice.close()
        bob.close()

        # Revoked client certificate must be rejected during handshake; the server reports the
        # reason over the encrypted channel, so the client sees an AuthenticationError.
        fast_ca.revoke_certificate(bob_serial)
        revoked_client = SecureTCPClient()
        with pytest.raises(AuthenticationError, match="revoked"):
            revoked_client.connect(
                host,
                port,
                ca_cert_pem=fast_ca.ca_cert_pem,
                suite=SUITE_ECDHE_GCM,
                auth_mode="cert",
                client_cert_pem=bob_cert,
                client_key_pem=bob_key,
            )
    finally:
        server.stop()


def test_tcp_service_rsa_eax_and_password_auth(
    tmp_path: Path,
    fast_ca: LocalCA,
    fast_pw_mgr: PasswordAuthManager,
) -> None:
    fast_pw_mgr.register_user("omar", "OmarPass#2026")
    srv_cert, srv_key, _ = fast_ca.issue_certificate("localhost", is_server=True)

    server = SecureTCPServer(
        ca=fast_ca,
        server_cert_pem=srv_cert,
        server_key_pem=srv_key,
        storage_dir=tmp_path / "rsa_storage",
        vault_passphrase="server-vault-secret",
        password_auth=fast_pw_mgr,
        vault_scrypt_n=1024,
    )
    server.start()
    try:
        host, port = server.server_address
        client = SecureTCPClient()
        ack = client.connect(
            host,
            port,
            ca_cert_pem=fast_ca.ca_cert_pem,
            suite=SUITE_RSA_EAX,
            auth_mode="password",
            username="omar",
            password="OmarPass#2026",
        )
        assert ack["identity"] == "omar"
        assert ack["suite"] == SUITE_RSA_EAX
        assert client.whoami()["identity"] == "omar"
        client.close()

        bad_client = SecureTCPClient()
        with pytest.raises(AuthenticationError, match="Invalid username or password"):
            bad_client.connect(
                host,
                port,
                ca_cert_pem=fast_ca.ca_cert_pem,
                suite=SUITE_RSA_EAX,
                auth_mode="password",
                username="omar",
                password="WrongPassword!",
            )
    finally:
        server.stop()


def test_secure_channel_direct_tamper_and_replay_detection() -> None:
    """Tests wire-level bit-flip (IntegrityError) and frame replay (ProtocolError) on SecureChannel."""
    s_client, s_mitm = socket.socketpair()
    key_c2s = block_cipher.generate_key(block_cipher.AES_256_GCM)
    key_s2c = block_cipher.generate_key(block_cipher.AES_256_GCM)

    sender = SecureChannel(s_client, key_c2s, key_s2c, block_cipher.AES_256_GCM, "C2S", "S2C")
    receiver = SecureChannel(s_mitm, key_s2c, key_c2s, block_cipher.AES_256_GCM, "S2C", "C2S")
    try:
        sender.send_record({"type": "MSG", "text": "legit-0"})
        assert receiver.recv_record()["text"] == "legit-0"

        # Capture a genuine wire frame at seq=1 and tamper with ciphertext.
        sender.send_record({"type": "MSG", "text": "legit-1"})
        captured_frame = recv_frame(s_mitm)

        tampered = json.loads(json.dumps(captured_frame))
        ct_bytes = bytearray(base64.b64decode(tampered["packet"]["ciphertext"]))
        ct_bytes[0] ^= 0x01
        tampered["packet"]["ciphertext"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")

        # Inject tampered frame into a local loopback socketpair to test receiver directly.
        inj_w, inj_r = socket.socketpair()
        inj_recv = SecureChannel(inj_r, key_s2c, key_c2s, block_cipher.AES_256_GCM, "S2C", "C2S")
        # Advance inj_recv expected_recv_seq by sending seq=0 first, then tampered seq=1.
        valid_0 = {
            "seq": 0,
            "dir": "C2S",
            "packet": block_cipher.encrypt(
                key_c2s, b'{"ok":1}', block_cipher.AES_256_GCM, aad=b"SCS-REC|C2S|0"
            ).to_dict(),
        }
        send_frame(inj_w, valid_0)
        assert inj_recv.recv_record() == {"ok": 1}

        send_frame(inj_w, tampered)
        with pytest.raises(IntegrityError):
            inj_recv.recv_record()

        # Replaying seq=0 when receiver expects seq=1 must fail with ProtocolError.
        send_frame(inj_w, valid_0)
        with pytest.raises(ProtocolError, match="sequence mismatch"):
            inj_recv.recv_record()

        inj_recv.close()
        inj_w.close()
    finally:
        sender.close()
        receiver.close()


def test_tcp_mitm_proxy_blocks_ciphertext_bitflip(tmp_path: Path, fast_ca: LocalCA) -> None:
    """End-to-end network proxy modifies a post-handshake TCP packet and verifies connection termination."""
    srv_cert, srv_key, _ = fast_ca.issue_certificate("localhost", is_server=True)
    cli_cert, cli_key, _ = fast_ca.issue_certificate("eve-victim")
    server = SecureTCPServer(
        ca=fast_ca,
        server_cert_pem=srv_cert,
        server_key_pem=srv_key,
        storage_dir=tmp_path / "mitm_storage",
        vault_passphrase="vault",
        vault_scrypt_n=1024,
    )
    server.start()
    proxy_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy_sock.bind(("127.0.0.1", 0))
    proxy_sock.listen(4)
    proxy_port = proxy_sock.getsockname()[1]

    def _run_proxy() -> None:
        cli_conn, _ = proxy_sock.accept()
        srv_conn = socket.create_connection(server.server_address, timeout=5.0)

        def _c2s() -> None:
            frame_idx = 0
            try:
                while True:
                    frame = recv_frame(cli_conn)
                    frame_idx += 1
                    # Frame 1: CLIENT_HELLO, Frame 2: CLIENT_FINISH, Frame 3: first encrypted app command.
                    if frame_idx == 3 and "packet" in frame:
                        ct = bytearray(base64.b64decode(frame["packet"]["ciphertext"]))
                        ct[0] ^= 0x40
                        frame["packet"]["ciphertext"] = base64.b64encode(bytes(ct)).decode("ascii")
                    send_frame(srv_conn, frame)
            except Exception:
                pass

        def _s2c() -> None:
            try:
                while True:
                    send_frame(cli_conn, recv_frame(srv_conn))
            except Exception:
                pass

        t1 = threading.Thread(target=_c2s, daemon=True)
        t2 = threading.Thread(target=_s2c, daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
        cli_conn.close()
        srv_conn.close()

    proxy_thread = threading.Thread(target=_run_proxy, daemon=True)
    proxy_thread.start()
    try:
        client = SecureTCPClient()
        client.connect(
            "127.0.0.1",
            proxy_port,
            ca_cert_pem=fast_ca.ca_cert_pem,
            suite=SUITE_ECDHE_GCM,
            auth_mode="cert",
            client_cert_pem=cli_cert,
            client_key_pem=cli_key,
        )
        # First encrypted command goes through the MITM tamper and server drops connection.
        with pytest.raises(ProtocolError):
            client.ping()
        client.close()
    finally:
        proxy_sock.close()
        proxy_thread.join(timeout=2.0)
        server.stop()


def test_http_service_auth_encryption_hmac_and_replay(fast_pw_mgr: PasswordAuthManager) -> None:
    fast_pw_mgr.register_user("alice", "AliceStrong!123")
    fast_pw_mgr.register_user("bob", "BobStrong!123")

    svc = SecureHTTPService(password_auth=fast_pw_mgr, clock_skew_seconds=30)
    svc.start()
    try:
        # A client pinned to the wrong server key fingerprint must refuse to proceed (MITM key swap).
        with pytest.raises(IntegrityError, match="pinned fingerprint"):
            SecureHTTPClient(svc.base_url, expected_server_fingerprint="00" * 32).login(
                "alice", "AliceStrong!123"
            )

        alice = SecureHTTPClient(svc.base_url, expected_server_fingerprint=svc.server_keypair.fingerprint)
        alice.login("alice", "AliceStrong!123")
        rid = alice.create_record("Lab Key", {"secret": "AES-GCM-256"})
        rec = alice.get_record(rid)
        assert rec["title"] == "Lab Key"
        assert rec["data"] == {"secret": "AES-GCM-256"}
        assert alice.list_records() == [rid]

        # Cross-user access must be denied (403).
        bob = SecureHTTPClient(svc.base_url)
        bob.login("bob", "BobStrong!123")
        with pytest.raises(Exception):
            bob.get_record(rid)

        # Replay of an already-used X-Nonce must return 409 Conflict.
        path = f"/api/records/{rid}"
        headers, _used_nonce = alice.signed_headers("GET", path, b"", nonce="fixed-replay-nonce-1")
        req1 = urllib.request.Request(f"{svc.base_url}{path}", headers=headers, method="GET")
        with urllib.request.urlopen(req1, timeout=5.0) as r1:
            assert r1.status == 200
        req2 = urllib.request.Request(f"{svc.base_url}{path}", headers=headers, method="GET")
        with pytest.raises(urllib.error.HTTPError) as exc_replay:
            urllib.request.urlopen(req2, timeout=5.0)
        assert exc_replay.value.code == 409

        # Tampered HMAC signature must return 403 Forbidden.
        bad_sig_headers, _ = alice.signed_headers("GET", path, b"")
        bad_sig_headers["X-Signature"] = "00" * 32
        req_sig = urllib.request.Request(f"{svc.base_url}{path}", headers=bad_sig_headers, method="GET")
        with pytest.raises(urllib.error.HTTPError) as exc_sig:
            urllib.request.urlopen(req_sig, timeout=5.0)
        assert exc_sig.value.code == 403

        # Stale timestamp outside skew window must return 401.
        stale_ts = f"{time.time() - 300:.3f}"
        stale_headers, _ = alice.signed_headers("GET", path, b"", timestamp=stale_ts)
        req_stale = urllib.request.Request(f"{svc.base_url}{path}", headers=stale_headers, method="GET")
        with pytest.raises(urllib.error.HTTPError) as exc_stale:
            urllib.request.urlopen(req_stale, timeout=5.0)
        assert exc_stale.value.code == 401
    finally:
        svc.stop()


def _start_server(ca: LocalCA, tmp_path: Path, name: str = "tcp_storage", **kwargs) -> SecureTCPServer:
    srv_cert, srv_key, _ = ca.issue_certificate("localhost", is_server=True)
    server = SecureTCPServer(
        ca=ca,
        server_cert_pem=srv_cert,
        server_key_pem=srv_key,
        storage_dir=tmp_path / name,
        vault_passphrase="server-vault-secret",
        vault_scrypt_n=1024,
        **kwargs,
    )
    server.start()
    return server


def test_certificate_login_cannot_be_relayed_through_a_rogue_server(tmp_path: Path, fast_ca: LocalCA) -> None:
    """Mallory holds a genuine CA-issued *server* certificate for another host. Alice is lured to
    Mallory, who forwards the real server's challenge to Alice and relays her signed answer.
    Both defences must hold: Alice rejects Mallory's certificate by hostname, and even a client
    that skipped that check produces a signature the real server rejects (channel binding)."""
    server = _start_server(fast_ca, tmp_path)
    evil_cert, evil_key, _ = fast_ca.issue_certificate(
        "totally-different-host", is_server=True, san_dns=["totally-different-host", "127.0.0.1"]
    )
    alice_cert, alice_key, _ = fast_ca.issue_certificate("alice")
    real_host, real_port = server.server_address

    owner = SecureTCPClient()
    owner.connect(real_host, real_port, ca_cert_pem=fast_ca.ca_cert_pem,
                  client_cert_pem=alice_cert, client_key_pem=alice_key)
    owner.upload_file("alice_secret.txt", b"ALICE-PRIVATE-DATA")
    owner.close()

    evil_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    evil_sock.bind(("127.0.0.1", 0))
    evil_sock.listen(4)
    evil_port = evil_sock.getsockname()[1]
    outcomes: list[dict] = []

    def _mallory() -> None:
        for _ in range(2):
            victim, _ = evil_sock.accept()
            result: dict = {}
            try:
                hello = recv_frame(victim)
                up = socket.create_connection((real_host, real_port), timeout=5.0)
                my_eph = public_key.generate_ecc_keypair("P-256")
                my_nonce = secrets.token_hex(16)
                send_frame(up, {"type": "CLIENT_HELLO", "version": PROTOCOL_VERSION, "suite": SUITE_ECDHE_GCM,
                                "auth_mode": "cert", "client_nonce": my_nonce,
                                "client_ephem_pub": my_eph.public_pem.decode()})
                real_hello = recv_frame(up)
                challenge = real_hello["auth_challenge"]
                ev_eph = public_key.generate_ecc_keypair("P-256")
                ev_nonce = secrets.token_hex(16)
                td = _handshake_transcript_digest(
                    PROTOCOL_VERSION, SUITE_ECDHE_GCM, "cert", hello["client_nonce"], hello["client_ephem_pub"],
                    ev_nonce, ev_eph.public_pem.decode(), challenge, server_cert_pem=evil_cert.decode())
                sig = public_key.sign_data(evil_key, b"SCS-HANDSHAKE|" + td)
                send_frame(victim, {"type": "SERVER_HELLO", "version": PROTOCOL_VERSION, "suite": SUITE_ECDHE_GCM,
                                    "server_nonce": ev_nonce, "server_cert_pem": evil_cert.decode(),
                                    "server_kex_pub": ev_eph.public_pem.decode(), "auth_challenge": challenge,
                                    "transcript_sig": base64.b64encode(sig).decode()})
                finish = recv_frame(victim)
                send_frame(up, {"type": "CLIENT_FINISH", "wrapped_premaster": None,
                                "auth_response": finish.get("auth_response")})
                td_real = _handshake_transcript_digest(
                    PROTOCOL_VERSION, SUITE_ECDHE_GCM, "cert", my_nonce, my_eph.public_pem.decode(),
                    real_hello["server_nonce"], real_hello["server_kex_pub"], challenge,
                    server_cert_pem=real_hello["server_cert_pem"])
                shared = public_key.ecdh_derive_shared_key(
                    my_eph.private_pem, real_hello["server_kex_pub"].encode(),
                    salt=bytes.fromhex(my_nonce) + bytes.fromhex(real_hello["server_nonce"]),
                    info=b"scs-handshake-kex", key_len=32)
                c2s, s2c = derive_session_keys(shared, hashlib.sha256(td_real).digest(), 32)
                chan = SecureChannel(up, c2s, s2c, block_cipher.AES_256_GCM, "C2S", "S2C")
                result["server_reply"] = chan.recv_record()
                chan.close()
            except Exception as exc:  # noqa: BLE001 - record whatever stopped the attack
                result["error"] = repr(exc)
            finally:
                victim.close()
                outcomes.append(result)

    attacker = threading.Thread(target=_mallory, daemon=True)
    attacker.start()
    try:
        # (1) A normal client dialling "localhost" rejects Mallory's certificate by name.
        with pytest.raises(AuthenticationError, match="hostname mismatch"):
            SecureTCPClient().connect("localhost", evil_port, ca_cert_pem=fast_ca.ca_cert_pem,
                                      client_cert_pem=alice_cert, client_key_pem=alice_key, timeout=5.0)
        # (2) Even when tricked into accepting that name, Alice's signature is bound to her
        # session with Mallory, so the real server refuses the relayed login.
        with pytest.raises((AuthenticationError, ProtocolError)):
            SecureTCPClient().connect("127.0.0.1", evil_port, ca_cert_pem=fast_ca.ca_cert_pem,
                                      client_cert_pem=alice_cert, client_key_pem=alice_key,
                                      server_name="totally-different-host", timeout=5.0)
        attacker.join(timeout=10.0)
        relayed = outcomes[-1]
        assert relayed.get("server_reply", {}).get("type") == "AUTH_FAILED"
        assert "signature verification failed" in relayed["server_reply"]["error"]
    finally:
        evil_sock.close()
        server.stop()


@pytest.mark.parametrize("swap", ["server_kex_pub", "client_ephem_pub"])
def test_tcp_handshake_rejects_mitm_key_substitution(tmp_path: Path, fast_ca: LocalCA, swap: str) -> None:
    """An active proxy replaces an ephemeral ECDH key during the handshake; the signed
    transcript no longer matches and the client aborts before any data is sent."""
    server = _start_server(fast_ca, tmp_path)
    cli_cert, cli_key, _ = fast_ca.issue_certificate("alice")
    attacker_key = public_key.generate_ecc_keypair("P-256").public_pem.decode()
    proxy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy.bind(("127.0.0.1", 0))
    proxy.listen(1)

    def _run() -> None:
        cli_conn, _ = proxy.accept()
        srv_conn = socket.create_connection(server.server_address, timeout=5.0)
        try:
            hello = recv_frame(cli_conn)
            if swap == "client_ephem_pub":
                hello["client_ephem_pub"] = attacker_key
            send_frame(srv_conn, hello)
            srv_hello = recv_frame(srv_conn)
            if swap == "server_kex_pub":
                srv_hello["server_kex_pub"] = attacker_key
            send_frame(cli_conn, srv_hello)
            send_frame(srv_conn, recv_frame(cli_conn))
        except Exception:
            pass
        finally:
            cli_conn.close()
            srv_conn.close()

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    try:
        with pytest.raises(AuthenticationError, match="transcript signature"):
            SecureTCPClient().connect("127.0.0.1", proxy.getsockname()[1], ca_cert_pem=fast_ca.ca_cert_pem,
                                      client_cert_pem=cli_cert, client_key_pem=cli_key, timeout=5.0)
    finally:
        t.join(timeout=3.0)
        proxy.close()
        server.stop()


def test_trust_store_without_ca_key_and_stored_file_protection(
    tmp_path: Path, fast_ca: LocalCA, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Server and client run from ca_cert.pem + crl.pem only; the file index is encrypted; an
    expired file KEK is rotated without losing access to files it protects."""
    trust = tmp_path / "trust"
    trust.mkdir()
    shutil.copy(fast_ca.ca_dir / "ca_cert.pem", trust)
    shutil.copy(fast_ca.ca_dir / "crl.pem", trust)
    verifier = LocalCA.load_trust(trust)
    srv_cert, srv_key, _ = fast_ca.issue_certificate("localhost", is_server=True)
    alice_cert, alice_key, _ = fast_ca.issue_certificate("alice")
    storage = tmp_path / "store"

    def _server() -> SecureTCPServer:
        srv = SecureTCPServer(ca=verifier, server_cert_pem=srv_cert, server_key_pem=srv_key,
                              storage_dir=storage, vault_passphrase="vault-pass", vault_scrypt_n=1024)
        srv.start()
        return srv

    def _client(srv: SecureTCPServer) -> SecureTCPClient:
        c = SecureTCPClient()
        c.connect(*srv.server_address, ca_cert_pem=verifier.ca_cert_pem, crl_pem=verifier.crl_pem,
                  client_cert_pem=alice_cert, client_key_pem=alice_key)
        return c

    server = _server()
    try:
        client = _client(server)
        secret = b"quarterly-figures-v1"
        client.upload_file("q4.txt", secret)
        with pytest.raises(ValueError, match="upload limit"):
            client.upload_file("huge.bin", b"\0" * (8 * 1024 * 1024 + 1))
        client.close()
    finally:
        server.stop()

    # Nothing on disk reveals file names or plaintext digests.
    digest = hashlib.sha256(secret).hexdigest().encode()
    for f in storage.rglob("*"):
        if f.is_file() and f.name != "server_kek_vault.json":
            assert digest not in f.read_bytes() and b"q4.txt" not in f.read_bytes()

    # 400 days later the original KEK has expired: the server rotates it and keeps working.
    real_now = key_manager._utcnow
    monkeypatch.setattr(key_manager, "_utcnow", lambda: real_now() + timedelta(days=400))
    server = _server()
    try:
        client = _client(server)
        assert client.download_file("q4.txt") == secret
        client.upload_file("q1.txt", b"new-year-data")
        assert client.download_file("q1.txt") == b"new-year-data"
        client.close()
    finally:
        server.stop()


def test_secure_channel_send_failure_raises_instead_of_hanging() -> None:
    s1, s2 = socket.socketpair()
    chan = SecureChannel(s1, bytes(32), bytes(32), block_cipher.AES_256_GCM, "C2S", "S2C")
    chan._enc_worker.key = b"bad-key"  # force the worker's encrypt() to fail
    try:
        with pytest.raises(ProtocolError, match="encryption failed"):
            chan.send_record({"type": "PING"})
    finally:
        chan.close()
        s2.close()
