"""Command-line interface for the Secure Communication Suite."""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import sys
from pathlib import Path

from . import block_cipher, hashing, public_key
from .auth import LocalCA, PasswordAuthManager
from .exceptions import CryptoSuiteError
from .key_manager import KeyVault


def _read_passphrase(arg_pass: str | None) -> str:
    if arg_pass is not None:
        return arg_pass
    return getpass.getpass("Passphrase: ")


def _cmd_cipher(args: argparse.Namespace) -> int:
    if args.action == "keygen":
        key = block_cipher.generate_key(args.alg)
        print(key.hex())
        return 0

    key = bytes.fromhex(args.key_hex)
    if args.action == "encrypt":
        if args.in_file and args.out_file:
            written = block_cipher.encrypt_file(args.in_file, args.out_file, key, algorithm=args.alg)
            print(json.dumps({"encrypted_bytes": written, "output": args.out_file}))
            return 0
        pkt = block_cipher.encrypt(
            key,
            args.text.encode("utf-8"),
            algorithm=args.alg,
            aad=args.aad.encode("utf-8"),
        )
        print(json.dumps(pkt.to_dict(), indent=2))
        return 0

    if args.action == "decrypt":
        if args.in_file and args.out_file:
            written = block_cipher.decrypt_file(args.in_file, args.out_file, key)
            print(json.dumps({"decrypted_bytes": written, "output": args.out_file}))
            return 0
        pkt = block_cipher.CiphertextPacket.from_dict(json.loads(args.packet_json))
        pt = block_cipher.decrypt(key, pkt, aad=args.aad.encode("utf-8"))
        print(pt.decode("utf-8"))
        return 0
    return 1


def _cmd_pubkey(args: argparse.Namespace) -> int:
    if args.action == "keygen":
        if args.alg.startswith("RSA"):
            bits = 3072 if "3072" in args.alg else 2048
            pair = public_key.generate_rsa_keypair(bits)
        else:
            curve = "P-384" if "384" in args.alg else "P-256"
            pair = public_key.generate_ecc_keypair(curve)
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{args.name}_private.pem").write_bytes(pair.private_pem)
        (out_dir / f"{args.name}_public.pem").write_bytes(pair.public_pem)
        print(json.dumps({"algorithm": pair.algorithm, "fingerprint": pair.fingerprint}))
        return 0

    if args.action == "sign":
        priv = Path(args.key).read_bytes()
        sig = public_key.sign_data(priv, args.text.encode("utf-8"))
        print(base64.b64encode(sig).decode("ascii"))
        return 0

    if args.action == "verify":
        pub = Path(args.key).read_bytes()
        sig = base64.b64decode(args.signature)
        ok = public_key.verify_signature(pub, args.text.encode("utf-8"), sig)
        print(json.dumps({"valid": ok}))
        return 0 if ok else 2

    if args.action == "hybrid-encrypt":
        pub = Path(args.key).read_bytes()
        env = public_key.hybrid_encrypt(pub, args.text.encode("utf-8"))
        print(json.dumps(env, indent=2))
        return 0

    if args.action == "hybrid-decrypt":
        priv = Path(args.key).read_bytes()
        env = json.loads(Path(args.envelope_file).read_text(encoding="utf-8"))
        pt = public_key.hybrid_decrypt(priv, env)
        print(pt.decode("utf-8"))
        return 0
    return 1


def _cmd_hash(args: argparse.Namespace) -> int:
    if args.action == "digest":
        if args.file:
            print(hashing.hash_file(args.file, algorithm=args.alg))
        else:
            print(hashing.hash_hex(args.text.encode("utf-8"), algorithm=args.alg))
        return 0

    if args.action == "verify":
        if args.file:
            ok = hashing.verify_file(args.file, args.expected, algorithm=args.alg)
        else:
            ok = hashing.verify_hash(args.text.encode("utf-8"), args.expected, algorithm=args.alg)
        print(json.dumps({"valid": ok}))
        return 0 if ok else 2

    if args.action == "hmac":
        key = bytes.fromhex(args.key_hex)
        print(hashing.compute_hmac_hex(key, args.text.encode("utf-8"), algorithm=args.alg))
        return 0
    return 1


def _cmd_vault(args: argparse.Namespace) -> int:
    pw = _read_passphrase(args.passphrase)
    if args.action == "init":
        v = KeyVault.create(args.vault, pw, overwrite=args.overwrite)
        v.lock()
        print(f"Initialized vault at {args.vault}")
        return 0

    v = KeyVault.open(args.vault, pw)
    try:
        if args.action == "gen-key":
            if args.key_type == "symmetric":
                meta = v.generate_symmetric_key(args.label, algorithm=args.alg or block_cipher.AES_256_GCM)
            else:
                meta = v.generate_asymmetric_keypair(args.label, algorithm=args.alg or "RSA-2048")
            print(json.dumps(meta.__dict__, indent=2))
        elif args.action == "list":
            print(json.dumps([m.__dict__ for m in v.list_keys()], indent=2))
        elif args.action == "rotate":
            meta = v.rotate_key(args.key_id)
            print(json.dumps(meta.__dict__, indent=2))
        elif args.action == "revoke":
            meta = v.revoke_key(args.key_id, reason=args.reason)
            print(json.dumps(meta.__dict__, indent=2))
        elif args.action == "export-pub":
            bundle = v.export_public_bundle(args.key_id)
            if args.pem_out:
                Path(args.pem_out).write_text(bundle["public_pem"], encoding="utf-8")
            print(json.dumps(bundle, indent=2))
        elif args.action == "import-peer":
            meta = v.import_peer_public_key(
                args.label,
                Path(args.pub).read_bytes(),
                expected_fingerprint=args.fingerprint,
            )
            print(json.dumps(meta.__dict__, indent=2))
        elif args.action == "share-key":
            # Key distribution: hybrid-encrypt a vault session key to the partner and sign it.
            envelope = v.create_key_distribution_envelope(
                session_key=v.get_symmetric_key(args.session_key_id),
                sender_signing_key_id=args.signing_key_id,
                recipient_public_pem=Path(args.recipient_pub).read_bytes(),
                purpose=args.purpose,
                ttl_seconds=args.ttl,
            )
            Path(args.out).write_text(json.dumps(envelope, indent=2), encoding="utf-8")
            print(json.dumps({"envelope": args.out, "metadata": envelope["metadata"]}, indent=2))
        elif args.action == "receive-key":
            envelope = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
            session_key, meta = v.open_key_distribution_envelope(
                envelope,
                recipient_key_id=args.recipient_key_id,
                sender_public_pem=Path(args.sender_pub).read_bytes(),
            )
            stored = v.import_symmetric_key(args.label, session_key, algorithm=args.alg)
            print(json.dumps({"stored_key": stored.__dict__, "envelope_metadata": meta}, indent=2))
        return 0
    finally:
        v.lock()


def _cmd_auth(args: argparse.Namespace) -> int:
    if args.action == "init-ca":
        ca = LocalCA.create(args.ca_dir, common_name=args.cn)
        print(f"Created Local CA at {ca.ca_dir}")
        return 0

    if args.action == "issue-cert":
        ca = LocalCA.load(args.ca_dir)
        if args.san and not args.server:
            raise CryptoSuiteError("--san applies only to server certificates (use with --server)")
        cert_pem, key_pem, serial = ca.issue_certificate(
            args.cn, is_server=args.server, san_dns=args.san or None
        )
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{args.cn}.crt.pem").write_bytes(cert_pem)
        (out / f"{args.cn}.key.pem").write_bytes(key_pem)
        print(json.dumps({"common_name": args.cn, "serial_number": serial}))
        return 0

    if args.action == "verify-cert":
        # Verification needs only the public CA certificate and CRL, never the CA private key.
        ca = LocalCA.load_trust(args.ca_dir)
        info = ca.verify_certificate(
            Path(args.cert).read_bytes(),
            require_server=args.server,
            require_client=not args.server,
        )
        info["public_pem"] = info["public_pem"].decode("utf-8")
        print(json.dumps(info, indent=2))
        return 0

    if args.action == "revoke-cert":
        ca = LocalCA.load(args.ca_dir)
        ca.revoke_certificate(int(args.serial))
        print(f"Revoked certificate serial {args.serial}")
        return 0

    if args.action == "register":
        password = args.password if args.password is not None else getpass.getpass("New password: ")
        with PasswordAuthManager(args.db) as mgr:
            mgr.register_user(args.username, password, role=args.role)
        print(f"Registered user '{args.username}'")
        return 0

    if args.action == "login":
        password = args.password if args.password is not None else getpass.getpass("Password: ")
        with PasswordAuthManager(args.db) as mgr:
            token = mgr.authenticate(args.username, password)
            claims = mgr.verify_token(token)
        print(json.dumps({"token": token, "claims": claims}, indent=2))
        return 0
    return 1


def _cmd_service(args: argparse.Namespace) -> int:
    import signal
    import time
    from .services import SecureHTTPService, SecureTCPServer

    if args.action == "demo":
        import subprocess
        demo_path = Path(__file__).resolve().parents[2] / "scripts" / "demo_end_to_end.py"
        if demo_path.is_file():
            return subprocess.call([sys.executable, str(demo_path)])
        print("Demo script not found; run scripts/demo_end_to_end.py from project root.", file=sys.stderr)
        return 1

    if args.action == "tcp-server":
        work_dir = Path(args.storage_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
        ca = LocalCA.load_trust(args.ca_dir)  # CA certificate + CRL only
        srv_cert = Path(args.cert).read_bytes()
        srv_key = Path(args.key).read_bytes()
        vault_pass = (
            args.vault_pass
            if args.vault_pass is not None
            else getpass.getpass("Server vault passphrase: ")
        )
        pw_mgr = PasswordAuthManager(args.db) if args.db else None
        server = SecureTCPServer(
            ca=ca,
            server_cert_pem=srv_cert,
            server_key_pem=srv_key,
            storage_dir=work_dir,
            vault_passphrase=vault_pass,
            host=args.host,
            port=args.port,
            password_auth=pw_mgr,
        )
        server.start()
        print(f"SecureTCPServer listening on {server.server_address[0]}:{server.server_address[1]}", flush=True)
        try:
            signal.pause() if hasattr(signal, "pause") else time.sleep(86400)
        except KeyboardInterrupt:
            pass
        finally:
            server.stop()
            if pw_mgr is not None:
                pw_mgr.close()
        return 0

    if args.action == "tcp-client":
        from .services import SecureTCPClient

        ca = LocalCA.load_trust(args.ca_dir)  # CA certificate + CRL only
        client = SecureTCPClient()
        password = args.password
        if args.auth == "password" and password is None:
            password = getpass.getpass("Password: ")
        ack = client.connect(
            args.host,
            args.port,
            ca_cert_pem=ca.ca_cert_pem,
            crl_pem=ca.crl_pem,
            suite=args.suite,
            auth_mode=args.auth,
            client_cert_pem=Path(args.cert).read_bytes() if args.cert else None,
            client_key_pem=Path(args.key).read_bytes() if args.key else None,
            username=args.username,
            password=password,
            server_name=args.server_name,
        )
        result: dict[str, object] = {"session": ack}
        try:
            if args.send_to:
                result["sent"] = client.send_message(args.send_to, args.message or "")
            if args.upload:
                up_path = Path(args.upload)
                result["uploaded"] = client.upload_file(up_path.name, up_path.read_bytes())
            if args.download:
                data = client.download_file(args.download)
                out_path = Path(args.out or args.download)
                out_path.write_bytes(data)
                result["downloaded"] = {"filename": args.download, "saved_to": str(out_path), "size": len(data)}
            if args.list:
                result["files"] = client.list_files()
            if args.poll:
                result["messages"] = client.poll_messages()
        finally:
            client.close()
        print(json.dumps(result, indent=2))
        return 0

    if args.action == "http-server":
        key_path = Path(args.key_file)
        if key_path.is_file():
            priv_pem = key_path.read_bytes()
            pub_pem = public_key.public_key_from_private(priv_pem)
            server_pair = public_key.AsymmetricKeyPair(
                algorithm="ECC-P256",
                private_pem=priv_pem,
                public_pem=pub_pem,
                fingerprint=public_key.public_key_fingerprint(pub_pem),
            )
        else:
            # Persist the server key so its fingerprint stays stable across restarts.
            server_pair = public_key.generate_ecc_keypair("P-256")
            key_path.parent.mkdir(parents=True, exist_ok=True)
            key_path.write_bytes(server_pair.private_pem)
            try:
                key_path.chmod(0o600)
            except OSError:
                pass
        pw_mgr = PasswordAuthManager(args.db)
        svc = SecureHTTPService(
            password_auth=pw_mgr, host=args.host, port=args.port, server_keypair=server_pair
        )
        svc.start()
        print(f"SecureHTTPService listening on {svc.base_url}", flush=True)
        print(f"Server key fingerprint (give this to clients out-of-band): {server_pair.fingerprint}", flush=True)
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            pass
        finally:
            svc.stop()
            pw_mgr.close()
        return 0

    if args.action == "http-client":
        from .services import SecureHTTPClient

        # The fingerprint is mandatory here: the client refuses a server key it cannot pin.
        http_client = SecureHTTPClient(args.url, expected_server_fingerprint=args.fingerprint)
        password = args.password if args.password is not None else getpass.getpass("Password: ")
        http_client.login(args.username, password)
        out: dict[str, object] = {"logged_in_as": args.username, "server_fingerprint": http_client.server_fingerprint}
        if args.create_title is not None:
            data = json.loads(args.create_data) if args.create_data else None
            out["created_record_id"] = http_client.create_record(args.create_title, data)
        if args.get:
            out["record"] = http_client.get_record(args.get)
        if args.list:
            out["record_ids"] = http_client.list_records()
        print(json.dumps(out, indent=2))
        return 0
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secure-comm",
        description="CSE461 Secure Communication Suite CLI",
    )
    parser.add_argument("--gui", action="store_true", help="Launch the desktop GUI")
    sub = parser.add_subparsers(dest="module")

    # cipher
    p_c = sub.add_parser("cipher", help="Block cipher operations")
    p_c_sub = p_c.add_subparsers(dest="action", required=True)
    p_ck = p_c_sub.add_parser("keygen")
    p_ck.add_argument("--alg", default=block_cipher.AES_256_GCM)
    p_ce = p_c_sub.add_parser("encrypt")
    p_ce.add_argument("--alg", default=block_cipher.AES_256_GCM)
    p_ce.add_argument("--key-hex", required=True)
    p_ce.add_argument("--text", default="")
    p_ce.add_argument("--aad", default="")
    p_ce.add_argument("--in-file")
    p_ce.add_argument("--out-file")
    p_cd = p_c_sub.add_parser("decrypt")
    p_cd.add_argument("--key-hex", required=True)
    p_cd.add_argument("--packet-json", default="")
    p_cd.add_argument("--aad", default="")
    p_cd.add_argument("--in-file")
    p_cd.add_argument("--out-file")

    # pubkey
    p_p = sub.add_parser("pubkey", help="RSA/ECC and hybrid operations")
    p_p_sub = p_p.add_subparsers(dest="action", required=True)
    p_pk = p_p_sub.add_parser("keygen")
    p_pk.add_argument("--alg", default="ECC-P256")
    p_pk.add_argument("--out-dir", required=True)
    p_pk.add_argument("--name", default="identity")
    p_ps = p_p_sub.add_parser("sign")
    p_ps.add_argument("--key", required=True)
    p_ps.add_argument("--text", required=True)
    p_pv = p_p_sub.add_parser("verify")
    p_pv.add_argument("--key", required=True)
    p_pv.add_argument("--text", required=True)
    p_pv.add_argument("--signature", required=True)
    p_phe = p_p_sub.add_parser("hybrid-encrypt")
    p_phe.add_argument("--key", required=True)
    p_phe.add_argument("--text", required=True)
    p_phd = p_p_sub.add_parser("hybrid-decrypt")
    p_phd.add_argument("--key", required=True)
    p_phd.add_argument("--envelope-file", required=True)

    # hash
    p_h = sub.add_parser("hash", help="Hashing and HMAC integrity")
    p_h_sub = p_h.add_subparsers(dest="action", required=True)
    p_hd = p_h_sub.add_parser("digest")
    p_hd.add_argument("--alg", default=hashing.SHA_256)
    p_hd.add_argument("--text", default="")
    p_hd.add_argument("--file")
    p_hv = p_h_sub.add_parser("verify")
    p_hv.add_argument("--alg", default=hashing.SHA_256)
    p_hv.add_argument("--expected", required=True)
    p_hv.add_argument("--text", default="")
    p_hv.add_argument("--file")
    p_hm = p_h_sub.add_parser("hmac")
    p_hm.add_argument("--alg", default=hashing.SHA_256)
    p_hm.add_argument("--key-hex", required=True)
    p_hm.add_argument("--text", required=True)

    # vault
    p_v = sub.add_parser("vault", help="Encrypted KeyVault management")
    p_v.add_argument("--vault", required=True)
    p_v.add_argument("--passphrase")
    p_v_sub = p_v.add_subparsers(dest="action", required=True)
    p_vi = p_v_sub.add_parser("init")
    p_vi.add_argument("--overwrite", action="store_true")
    p_vg = p_v_sub.add_parser("gen-key")
    p_vg.add_argument("--label", required=True)
    p_vg.add_argument("--key-type", choices=["symmetric", "asymmetric"], default="symmetric")
    p_vg.add_argument(
        "--alg",
        default=None,
        help="Default: AES-256-GCM for symmetric keys, RSA-2048 for asymmetric keypairs",
    )
    p_v_sub.add_parser("list")
    p_vr = p_v_sub.add_parser("rotate")
    p_vr.add_argument("--key-id", required=True)
    p_vx = p_v_sub.add_parser("revoke")
    p_vx.add_argument("--key-id", required=True)
    p_vx.add_argument("--reason", default="revoked via CLI")
    p_ve = p_v_sub.add_parser("export-pub")
    p_ve.add_argument("--key-id", required=True)
    p_ve.add_argument("--pem-out", help="Also write the public key PEM to this file")
    p_vp = p_v_sub.add_parser("import-peer", help="Import a partner's public key (optionally fingerprint-checked)")
    p_vp.add_argument("--label", required=True)
    p_vp.add_argument("--pub", required=True, help="Partner public key PEM file")
    p_vp.add_argument("--fingerprint", help="Expected SHA-256 fingerprint obtained out-of-band")
    p_vs = p_v_sub.add_parser("share-key", help="Create a signed, hybrid-encrypted key distribution envelope")
    p_vs.add_argument("--session-key-id", required=True, help="Vault symmetric key to share")
    p_vs.add_argument("--signing-key-id", required=True, help="Vault keypair used to sign the envelope")
    p_vs.add_argument("--recipient-pub", required=True, help="Recipient public key PEM file")
    p_vs.add_argument("--out", required=True, help="Envelope JSON output file")
    p_vs.add_argument("--purpose", default="session")
    p_vs.add_argument("--ttl", type=int, default=300, help="Envelope lifetime in seconds")
    p_vrk = p_v_sub.add_parser("receive-key", help="Verify and unwrap a key distribution envelope into the vault")
    p_vrk.add_argument("--envelope", required=True)
    p_vrk.add_argument("--recipient-key-id", required=True, help="Vault keypair the envelope was encrypted to")
    p_vrk.add_argument("--sender-pub", required=True, help="Sender public key PEM file (signature check)")
    p_vrk.add_argument("--label", default="received-session-key")
    p_vrk.add_argument("--alg", default=block_cipher.AES_256_GCM)

    # auth
    p_a = sub.add_parser("auth", help="Password and X.509 PKI authentication")
    p_a_sub = p_a.add_subparsers(dest="action", required=True)
    p_ac = p_a_sub.add_parser("init-ca")
    p_ac.add_argument("--ca-dir", required=True)
    p_ac.add_argument("--cn", default="SCS Local Root CA")
    p_ai = p_a_sub.add_parser("issue-cert")
    p_ai.add_argument("--ca-dir", required=True)
    p_ai.add_argument("--cn", required=True)
    p_ai.add_argument("--out-dir", required=True)
    p_ai.add_argument("--server", action="store_true")
    p_ai.add_argument(
        "--san",
        action="append",
        metavar="NAME",
        help="Host name or IP the server certificate is valid for (repeatable; default: --cn)",
    )
    p_av = p_a_sub.add_parser("verify-cert")
    p_av.add_argument("--ca-dir", required=True)
    p_av.add_argument("--cert", required=True)
    p_av.add_argument("--server", action="store_true")
    p_ar = p_a_sub.add_parser("revoke-cert")
    p_ar.add_argument("--ca-dir", required=True)
    p_ar.add_argument("--serial", required=True)
    p_au = p_a_sub.add_parser("register")
    p_au.add_argument("--db", required=True)
    p_au.add_argument("--username", required=True)
    p_au.add_argument("--password", help="Prompted securely if omitted (recommended)")
    p_au.add_argument("--role", default="user")
    p_al = p_a_sub.add_parser("login")
    p_al.add_argument("--db", required=True)
    p_al.add_argument("--username", required=True)
    p_al.add_argument("--password", help="Prompted securely if omitted (recommended)")

    # service
    p_s = sub.add_parser("service", help="Run secured TCP/HTTP services or demo")
    p_s_sub = p_s.add_subparsers(dest="action", required=True)
    p_s_sub.add_parser("demo")
    p_st = p_s_sub.add_parser("tcp-server")
    p_st.add_argument("--host", default="127.0.0.1")
    p_st.add_argument("--port", type=int, default=9443)
    p_st.add_argument("--ca-dir", required=True, help="Trust directory holding ca_cert.pem and crl.pem")
    p_st.add_argument("--cert", required=True)
    p_st.add_argument("--key", required=True)
    p_st.add_argument("--storage-dir", required=True)
    p_st.add_argument(
        "--vault-pass",
        help="Passphrase of the server's file-KEK vault (prompted securely if omitted)",
    )
    p_st.add_argument("--db")
    p_scl = p_s_sub.add_parser("tcp-client", help="Connect to a SecureTCPServer and run encrypted commands")
    p_scl.add_argument("--host", default="127.0.0.1")
    p_scl.add_argument("--port", type=int, default=9443)
    p_scl.add_argument("--ca-dir", required=True, help="Trust directory holding ca_cert.pem and crl.pem")
    p_scl.add_argument(
        "--server-name",
        help="Name the server certificate must carry (defaults to --host)",
    )
    p_scl.add_argument(
        "--suite",
        choices=["ECDHE-P256-AES256-GCM", "RSA-OAEP-AES128-EAX"],
        default="ECDHE-P256-AES256-GCM",
    )
    p_scl.add_argument("--auth", choices=["cert", "password"], default="cert")
    p_scl.add_argument("--cert", help="Client certificate PEM (cert auth)")
    p_scl.add_argument("--key", help="Client private key PEM (cert auth)")
    p_scl.add_argument("--username")
    p_scl.add_argument("--password", help="Prompted securely if omitted with --auth password")
    p_scl.add_argument("--send-to", help="Recipient identity for an encrypted message")
    p_scl.add_argument("--message")
    p_scl.add_argument("--upload", help="Local file to store encrypted at rest on the server")
    p_scl.add_argument("--download", help="Stored file name to fetch and SHA-256 verify")
    p_scl.add_argument("--out", help="Where to save the downloaded file")
    p_scl.add_argument("--list", action="store_true", help="List files in the server vault")
    p_scl.add_argument("--poll", action="store_true", help="Fetch messages addressed to you")
    p_sh = p_s_sub.add_parser("http-server")
    p_sh.add_argument("--host", default="127.0.0.1")
    p_sh.add_argument("--port", type=int, default=8443)
    p_sh.add_argument("--db", required=True)
    p_sh.add_argument(
        "--key-file",
        default="http_server_key.pem",
        help="Server ECC private key (created on first start; keeps the fingerprint stable)",
    )
    p_shc = p_s_sub.add_parser("http-client", help="Log in to a SecureHTTPService with a pinned server key")
    p_shc.add_argument("--url", default="http://127.0.0.1:8443")
    p_shc.add_argument("--fingerprint", required=True, help="Server key fingerprint printed by http-server")
    p_shc.add_argument("--username", required=True)
    p_shc.add_argument("--password", help="Prompted securely if omitted (recommended)")
    p_shc.add_argument("--create-title", help="Create an encrypted record with this title")
    p_shc.add_argument("--create-data", help="JSON data for the new record")
    p_shc.add_argument("--get", help="Fetch and decrypt a record by id")
    p_shc.add_argument("--list", action="store_true", help="List your record ids")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.gui:
        from .gui import launch_gui

        launch_gui()
        return 0
    if not args.module:
        parser.print_help()
        return 0

    try:
        if args.module == "cipher":
            return _cmd_cipher(args)
        if args.module == "pubkey":
            return _cmd_pubkey(args)
        if args.module == "hash":
            return _cmd_hash(args)
        if args.module == "vault":
            return _cmd_vault(args)
        if args.module == "auth":
            return _cmd_auth(args)
        if args.module == "service":
            return _cmd_service(args)
    except (CryptoSuiteError, OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 1
