"""End-to-end verification walkthrough across all six CSE461 Secure Communication Suite modules."""

from __future__ import annotations

import queue
import tempfile
from pathlib import Path

from secure_comm import block_cipher, hashing, public_key
from secure_comm.auth import CertificateAuthenticator, LocalCA, PasswordAuthManager
from secure_comm.key_manager import KeyVault
from secure_comm.services import (
    SUITE_ECDHE_GCM,
    SecureHTTPClient,
    SecureHTTPService,
    SecureTCPClient,
    SecureTCPServer,
)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="scs_demo_") as tmp:
        root = Path(tmp)
        print("[1/6] Block Cipher Module & Fixed EncryptionWorker")
        aes_key = block_cipher.generate_key(block_cipher.AES_256_GCM)
        pkt = block_cipher.encrypt(aes_key, b"Confidential frame payload", block_cipher.AES_256_GCM, aad=b"hdr-1")
        recovered = block_cipher.decrypt(aes_key, pkt, aad=b"hdr-1")
        assert recovered == b"Confidential frame payload"

        pt_q: queue.Queue = queue.Queue()
        ct_q: queue.Queue = queue.Queue()
        worker = block_cipher.EncryptionWorker(pt_q, ct_q, algorithm=block_cipher.AES_128_EAX)
        worker.start()
        for idx in range(5):
            pt_q.put(f"queued-message-{idx}".encode("utf-8"))
        pt_q.put(None)
        worker.join(timeout=3.0)
        nonces = [ct_q.get_nowait().nonce for _ in range(5)]
        assert len(set(nonces)) == 5
        print(f"      AES-256-GCM round-trip OK; EncryptionWorker emitted {len(nonces)} unique nonces.")

        print("[2/6] Public Key Cryptosystem Module (RSA-2048 & ECC P-256)")
        rsa_bob = public_key.generate_rsa_keypair(2048)
        ecc_alice = public_key.generate_ecc_keypair("P-256")
        hybrid_env = public_key.hybrid_encrypt(rsa_bob.public_pem, b"Asymmetric session bootstrap")
        assert public_key.hybrid_decrypt(rsa_bob.private_pem, hybrid_env) == b"Asymmetric session bootstrap"
        sig = public_key.ecc_sign(ecc_alice.private_pem, b"transcript-digest")
        assert public_key.ecc_verify(ecc_alice.public_pem, b"transcript-digest", sig)
        print(f"      RSA-2048 fingerprint: {rsa_bob.fingerprint[:16]}..., ECC-P256 fingerprint: {ecc_alice.fingerprint[:16]}...")

        print("[3/6] Hashing & Integrity Module (SHA-256, SHA-512, HMAC-SHA256)")
        sample_file = root / "artifact.bin"
        sample_file.write_bytes(b"Firmware image payload" * 100)
        digest = hashing.hash_file(sample_file, hashing.SHA_256)
        assert hashing.verify_file(sample_file, digest, hashing.SHA_256)
        mac = hashing.compute_hmac_hex(aes_key, b"control-command", hashing.SHA_256)
        assert hashing.verify_hmac(aes_key, b"control-command", mac, hashing.SHA_256)
        print(f"      SHA-256 file digest verified ({digest[:16]}...); HMAC-SHA256 verified.")

        print("[4/6] Key Management Module (KeyVault & Signed Distribution Envelope)")
        alice_vault = KeyVault.create(root / "alice_vault.json", "alice-master-pass", scrypt_n=4096)
        bob_vault = KeyVault.create(root / "bob_vault.json", "bob-master-pass", scrypt_n=4096)
        a_id = alice_vault.generate_asymmetric_keypair("alice-signing", "ECC-P256")
        b_id = bob_vault.generate_asymmetric_keypair("bob-enc", "ECC-P256")
        session_k = block_cipher.generate_key(block_cipher.AES_256_GCM)
        dist_env = alice_vault.create_key_distribution_envelope(
            session_key=session_k,
            sender_signing_key_id=a_id.key_id,
            recipient_public_pem=bob_vault.export_public_bundle(b_id.key_id)["public_pem"].encode("utf-8"),
        )
        unwrapped, _meta = bob_vault.open_key_distribution_envelope(
            dist_env,
            recipient_key_id=b_id.key_id,
            sender_public_pem=alice_vault.export_public_bundle(a_id.key_id)["public_pem"].encode("utf-8"),
        )
        assert unwrapped == session_k
        rotated = alice_vault.rotate_key(a_id.key_id)
        assert rotated.version == 2
        alice_vault.lock()
        bob_vault.lock()
        print("      KeyVault scrypt unlock, signed key distribution, and v1->v2 rotation verified.")

        print("[5/6] Authentication Module (Password scrypt+HMAC & Local X.509 CA)")
        pw_mgr = PasswordAuthManager(root / "users.db", scrypt_n=4096)
        pw_mgr.register_user("alice", "AlicePass#2026")
        token = pw_mgr.authenticate("alice", "AlicePass#2026")
        assert pw_mgr.verify_token(token)["sub"] == "alice"

        ca = LocalCA.create(root / "ca")
        srv_cert, srv_key, _ = ca.issue_certificate("localhost", is_server=True)
        cli_cert, cli_key, _ = ca.issue_certificate("alice")
        bob_cert, bob_key, _ = ca.issue_certificate("bob")
        cert_auth = CertificateAuthenticator(ca)
        chal = cert_auth.create_challenge()
        resp = CertificateAuthenticator.sign_challenge(chal, cli_key, cli_cert)
        assert cert_auth.verify_challenge_response(resp)["common_name"] == "alice"
        print("      Password token verified; X.509 Root CA & challenge-response verified.")

        print("[6/6] Internet Services Security Module (TCP Messaging/File Vault & HTTP API)")
        tcp_server = SecureTCPServer(
            ca=ca,
            server_cert_pem=srv_cert,
            server_key_pem=srv_key,
            storage_dir=root / "tcp_store",
            vault_passphrase="tcp-vault-secret",
            password_auth=pw_mgr,
            vault_scrypt_n=4096,
        )
        tcp_server.start()
        http_service = SecureHTTPService(password_auth=pw_mgr)
        http_service.start()
        try:
            host, port = tcp_server.server_address
            c_alice = SecureTCPClient()
            c_bob = SecureTCPClient()
            c_alice.connect(
                host,
                port,
                ca_cert_pem=ca.ca_cert_pem,
                suite=SUITE_ECDHE_GCM,
                auth_mode="cert",
                client_cert_pem=cli_cert,
                client_key_pem=cli_key,
            )
            c_bob.connect(
                host,
                port,
                ca_cert_pem=ca.ca_cert_pem,
                suite=SUITE_ECDHE_GCM,
                auth_mode="cert",
                client_cert_pem=bob_cert,
                client_key_pem=bob_key,
            )

            c_alice.send_message("bob", "Encrypted channel online.")
            inbox = c_bob.poll_messages()
            assert len(inbox) == 1 and inbox[0]["text"] == "Encrypted channel online."

            c_alice.upload_file("report.txt", b"Encrypted-at-rest verification payload")
            assert c_bob.download_file("report.txt") == b"Encrypted-at-rest verification payload"
            c_alice.close()
            c_bob.close()

            # The server key fingerprint is pinned out-of-band, defeating MITM key substitution.
            http_cli = SecureHTTPClient(
                http_service.base_url,
                expected_server_fingerprint=http_service.server_keypair.fingerprint,
            )
            http_cli.login("alice", "AlicePass#2026")
            rec_id = http_cli.create_record("Audit", {"ok": True})
            rec = http_cli.get_record(rec_id)
            assert rec["data"] == {"ok": True}
            print("      TCP encrypted messaging, at-rest file vault, and HMAC-signed HTTP API verified.")
        finally:
            http_service.stop()
            tcp_server.stop()
            pw_mgr.close()

    print("All 6 user stories completed successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
