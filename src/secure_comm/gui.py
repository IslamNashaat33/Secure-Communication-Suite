"""Desktop tkinter workbench covering all six modules of the Secure Communication Suite."""

from __future__ import annotations

import base64
import json
import tempfile
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, scrolledtext, ttk

from . import block_cipher, hashing, public_key
from .auth import LocalCA, PasswordAuthManager
from .exceptions import CryptoSuiteError
from .key_manager import DEFAULT_SCRYPT_N, KeyVault
from .services import SUITE_ECDHE_GCM, SecureTCPClient, SecureTCPServer


class SecureCommApp:
    """Six-tab interactive GUI exposing symmetric, asymmetric, hashing, vault, auth, and TCP services."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("CSE461 Secure Communication Suite")
        self.root.geometry("960x680")

        self._style = ttk.Style()
        if "clam" in self._style.theme_names():
            self._style.theme_use("clam")

        self._temp_dir = Path(tempfile.mkdtemp(prefix="scs_gui_"))
        self._vault: KeyVault | None = None
        self._ca: LocalCA | None = None
        self._pw_mgr: PasswordAuthManager | None = None
        self._tcp_server: SecureTCPServer | None = None
        self._tcp_client: SecureTCPClient | None = None
        self._issued_certs: dict[str, tuple[bytes, bytes, int]] = {}
        self._last_envelope: dict | None = None
        self._last_rsa_pair: public_key.AsymmetricKeyPair | None = None
        self._last_ecc_pair: public_key.AsymmetricKeyPair | None = None

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=10)

        self._build_cipher_tab()
        self._build_pubkey_tab()
        self._build_hash_tab()
        self._build_vault_tab()
        self._build_auth_tab()
        self._build_service_tab()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        # Any exception raised inside a button handler is shown to the user in a dialog
        # instead of only being printed to the terminal.
        self.root.report_callback_exception = self._report_callback_error

    def _report_callback_error(self, exc_type: type, exc: BaseException, _tb: object) -> None:
        messagebox.showerror("Operation failed", f"{exc_type.__name__}: {exc}")

    def _on_close(self) -> None:
        try:
            if self._tcp_client is not None:
                self._tcp_client.close()
            if self._tcp_server is not None:
                self._tcp_server.stop()
            if self._pw_mgr is not None:
                self._pw_mgr.close()
            if self._vault is not None:
                self._vault.lock()
        finally:
            self.root.destroy()

    @staticmethod
    def _set_text(widget: scrolledtext.ScrolledText, content: str) -> None:
        widget.delete("1.0", tk.END)
        widget.insert("1.0", content)

    def _build_cipher_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(frame, text="Block Cipher")

        controls = ttk.Frame(frame)
        controls.pack(fill="x", pady=(0, 8))
        ttk.Label(controls, text="Algorithm:").pack(side="left")
        self.cipher_alg_var = tk.StringVar(value=block_cipher.AES_256_GCM)
        ttk.Combobox(
            controls,
            textvariable=self.cipher_alg_var,
            values=sorted(block_cipher.SUPPORTED_ALGORITHMS),
            state="readonly",
            width=16,
        ).pack(side="left", padx=(6, 12))

        ttk.Label(controls, text="Key (hex):").pack(side="left")
        self.cipher_key_var = tk.StringVar(value=block_cipher.generate_key(block_cipher.AES_256_GCM).hex())
        ttk.Entry(controls, textvariable=self.cipher_key_var, width=48).pack(side="left", padx=(6, 6))
        ttk.Button(controls, text="New Key", command=self._cipher_gen_key).pack(side="left")

        ttk.Label(frame, text="Plaintext / Input:").pack(anchor="w")
        self.cipher_in = scrolledtext.ScrolledText(frame, height=6, font=("Consolas", 10))
        self.cipher_in.pack(fill="x", pady=(2, 8))
        self.cipher_in.insert("1.0", "CSE461 confidential payload over block cipher.")

        aad_row = ttk.Frame(frame)
        aad_row.pack(fill="x", pady=(0, 8))
        ttk.Label(aad_row, text="AAD (optional):").pack(side="left")
        self.cipher_aad_var = tk.StringVar(value="header-v1")
        ttk.Entry(aad_row, textvariable=self.cipher_aad_var, width=32).pack(side="left", padx=(6, 12))
        ttk.Button(aad_row, text="Encrypt", command=self._cipher_encrypt).pack(side="left", padx=4)
        ttk.Button(aad_row, text="Decrypt Packet", command=self._cipher_decrypt).pack(side="left", padx=4)

        ttk.Label(frame, text="Ciphertext Packet (JSON) / Decrypted Output:").pack(anchor="w")
        self.cipher_out = scrolledtext.ScrolledText(frame, height=14, font=("Consolas", 10))
        self.cipher_out.pack(fill="both", expand=True, pady=(2, 0))

    def _cipher_gen_key(self) -> None:
        alg = self.cipher_alg_var.get()
        self.cipher_key_var.set(block_cipher.generate_key(alg).hex())

    def _cipher_encrypt(self) -> None:
        try:
            alg = self.cipher_alg_var.get()
            key = bytes.fromhex(self.cipher_key_var.get().strip())
            pt = self.cipher_in.get("1.0", tk.END).rstrip("\n").encode("utf-8")
            aad = self.cipher_aad_var.get().encode("utf-8") if alg in block_cipher.AEAD_ALGORITHMS else b""
            pkt = block_cipher.encrypt(key, pt, algorithm=alg, aad=aad)
            self._set_text(self.cipher_out, json.dumps(pkt.to_dict(), indent=2))
        except Exception as exc:
            messagebox.showerror("Encryption Error", str(exc))

    def _cipher_decrypt(self) -> None:
        try:
            key = bytes.fromhex(self.cipher_key_var.get().strip())
            pkt = block_cipher.CiphertextPacket.from_dict(json.loads(self.cipher_out.get("1.0", tk.END)))
            aad = self.cipher_aad_var.get().encode("utf-8") if pkt.algorithm in block_cipher.AEAD_ALGORITHMS else b""
            pt = block_cipher.decrypt(key, pkt, aad=aad)
            self._set_text(self.cipher_out, pt.decode("utf-8"))
        except Exception as exc:
            messagebox.showerror("Decryption Error", str(exc))

    def _build_pubkey_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(frame, text="Public Key & Hybrid")

        top = ttk.Frame(frame)
        top.pack(fill="x", pady=(0, 8))
        ttk.Button(top, text="Generate ECC P-256 Keypair", command=self._pk_gen_ecc).pack(side="left", padx=(0, 6))
        ttk.Button(top, text="Generate RSA-2048 Keypair", command=self._pk_gen_rsa).pack(side="left", padx=(0, 12))
        self.pk_alg_var = tk.StringVar(value="ECC-P256")
        ttk.Combobox(top, textvariable=self.pk_alg_var, values=["ECC-P256", "RSA-2048"], state="readonly", width=12).pack(side="left")

        self.pk_fp_label = ttk.Label(frame, text="Active Fingerprint: (none)")
        self.pk_fp_label.pack(anchor="w", pady=(0, 6))

        ttk.Label(frame, text="Message:").pack(anchor="w")
        self.pk_msg = scrolledtext.ScrolledText(frame, height=5, font=("Consolas", 10))
        self.pk_msg.pack(fill="x", pady=(2, 8))
        self.pk_msg.insert("1.0", "Session key negotiation and signed message payload.")

        btns = ttk.Frame(frame)
        btns.pack(fill="x", pady=(0, 8))
        ttk.Button(btns, text="Hybrid Encrypt", command=self._pk_hybrid_enc).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="Hybrid Decrypt", command=self._pk_hybrid_dec).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="Sign Message", command=self._pk_sign).pack(side="left", padx=(0, 6))
        ttk.Button(btns, text="Verify Signature", command=self._pk_verify).pack(side="left")

        ttk.Label(frame, text="Output / Envelope / Signature:").pack(anchor="w")
        self.pk_out = scrolledtext.ScrolledText(frame, height=14, font=("Consolas", 10))
        self.pk_out.pack(fill="both", expand=True)

    def _active_pair(self) -> public_key.AsymmetricKeyPair:
        if self.pk_alg_var.get() == "RSA-2048":
            if self._last_rsa_pair is None:
                self._pk_gen_rsa()
            assert self._last_rsa_pair is not None
            return self._last_rsa_pair
        if self._last_ecc_pair is None:
            self._pk_gen_ecc()
        assert self._last_ecc_pair is not None
        return self._last_ecc_pair

    def _pk_gen_ecc(self) -> None:
        self._last_ecc_pair = public_key.generate_ecc_keypair("P-256")
        self.pk_alg_var.set("ECC-P256")
        self.pk_fp_label.config(text=f"Active Fingerprint (ECC-P256): {self._last_ecc_pair.fingerprint}")
        self._set_text(self.pk_out, self._last_ecc_pair.public_pem.decode("utf-8"))

    def _pk_gen_rsa(self) -> None:
        self._last_rsa_pair = public_key.generate_rsa_keypair(2048)
        self.pk_alg_var.set("RSA-2048")
        self.pk_fp_label.config(text=f"Active Fingerprint (RSA-2048): {self._last_rsa_pair.fingerprint}")
        self._set_text(self.pk_out, self._last_rsa_pair.public_pem.decode("utf-8"))

    def _pk_hybrid_enc(self) -> None:
        pair = self._active_pair()
        pt = self.pk_msg.get("1.0", tk.END).rstrip("\n").encode("utf-8")
        self._last_envelope = public_key.hybrid_encrypt(pair.public_pem, pt)
        self._set_text(self.pk_out, json.dumps(self._last_envelope, indent=2))

    def _pk_hybrid_dec(self) -> None:
        try:
            pair = self._active_pair()
            env = json.loads(self.pk_out.get("1.0", tk.END))
            pt = public_key.hybrid_decrypt(pair.private_pem, env)
            self._set_text(self.pk_out, f"Decrypted plaintext:\n{pt.decode('utf-8')}")
        except Exception as exc:
            messagebox.showerror("Hybrid Decrypt Error", str(exc))

    def _pk_sign(self) -> None:
        pair = self._active_pair()
        msg = self.pk_msg.get("1.0", tk.END).rstrip("\n").encode("utf-8")
        sig = public_key.sign_data(pair.private_pem, msg)
        self._set_text(self.pk_out, base64.b64encode(sig).decode("ascii"))

    def _pk_verify(self) -> None:
        try:
            pair = self._active_pair()
            msg = self.pk_msg.get("1.0", tk.END).rstrip("\n").encode("utf-8")
            sig = base64.b64decode(self.pk_out.get("1.0", tk.END).strip())
            ok = public_key.verify_signature(pair.public_pem, msg, sig)
            messagebox.showinfo("Signature Verification", f"Signature valid: {ok}")
        except Exception as exc:
            messagebox.showerror("Verification Error", str(exc))

    def _build_hash_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(frame, text="Hashing & HMAC")

        top = ttk.Frame(frame)
        top.pack(fill="x", pady=(0, 8))
        ttk.Label(top, text="Algorithm:").pack(side="left")
        self.hash_alg_var = tk.StringVar(value=hashing.SHA_256)
        ttk.Combobox(top, textvariable=self.hash_alg_var, values=sorted(hashing.SUPPORTED_HASH_ALGORITHMS), state="readonly", width=10).pack(side="left", padx=(6, 12))
        ttk.Label(top, text="HMAC Key (optional text):").pack(side="left")
        self.hmac_key_var = tk.StringVar(value="shared-hmac-secret")
        ttk.Entry(top, textvariable=self.hmac_key_var, width=26).pack(side="left", padx=(6, 12))
        ttk.Button(top, text="Compute Digest", command=self._compute_hash).pack(side="left", padx=(0, 6))
        ttk.Button(top, text="Compute HMAC", command=self._compute_hmac).pack(side="left")

        ttk.Label(frame, text="Input Data:").pack(anchor="w")
        self.hash_in = scrolledtext.ScrolledText(frame, height=8, font=("Consolas", 10))
        self.hash_in.pack(fill="x", pady=(2, 8))
        self.hash_in.insert("1.0", "Integrity verification message.")

        ttk.Label(frame, text="Digest / HMAC Output:").pack(anchor="w")
        self.hash_out = scrolledtext.ScrolledText(frame, height=12, font=("Consolas", 10))
        self.hash_out.pack(fill="both", expand=True)

    def _compute_hash(self) -> None:
        data = self.hash_in.get("1.0", tk.END).rstrip("\n").encode("utf-8")
        alg = self.hash_alg_var.get()
        digest = hashing.hash_hex(data, algorithm=alg)
        note = "\n\nWarning: MD5 is collision-broken; use SHA-256 for integrity." if alg == hashing.MD5 else ""
        self._set_text(self.hash_out, f"{alg}:\n{digest}{note}")

    def _compute_hmac(self) -> None:
        data = self.hash_in.get("1.0", tk.END).rstrip("\n").encode("utf-8")
        key = self.hmac_key_var.get().encode("utf-8")
        mac = hashing.compute_hmac_hex(key, data, algorithm=self.hash_alg_var.get())
        self._set_text(self.hash_out, f"HMAC-{self.hash_alg_var.get()}:\n{mac}")

    def _build_vault_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(frame, text="Key Vault")

        row1 = ttk.Frame(frame)
        row1.pack(fill="x", pady=(0, 8))
        ttk.Label(row1, text="Passphrase:").pack(side="left")
        self.vault_pw_var = tk.StringVar(value="demo-vault-passphrase")
        ttk.Entry(row1, textvariable=self.vault_pw_var, show="*", width=26).pack(side="left", padx=(6, 8))
        ttk.Button(row1, text="Create / Open Vault", command=self._vault_open).pack(side="left", padx=4)
        ttk.Button(row1, text="Generate AES-256 Key", command=lambda: self._vault_gen("sym")).pack(side="left", padx=4)
        ttk.Button(row1, text="Generate RSA-2048 Keypair", command=lambda: self._vault_gen("asym")).pack(side="left", padx=4)
        ttk.Button(row1, text="Refresh", command=self._vault_refresh).pack(side="left", padx=4)

        row2 = ttk.Frame(frame)
        row2.pack(fill="x", pady=(0, 8))
        ttk.Label(row2, text="Selected Key ID:").pack(side="left")
        self.vault_id_var = tk.StringVar()
        ttk.Entry(row2, textvariable=self.vault_id_var, width=22).pack(side="left", padx=(6, 8))
        ttk.Button(row2, text="Rotate Key", command=self._vault_rotate).pack(side="left", padx=4)
        ttk.Button(row2, text="Revoke Key", command=self._vault_revoke).pack(side="left", padx=4)

        self.vault_out = scrolledtext.ScrolledText(frame, height=18, font=("Consolas", 10))
        self.vault_out.pack(fill="both", expand=True)

    def _vault_open(self) -> None:
        try:
            vpath = self._temp_dir / "gui_vault.json"
            pw = self.vault_pw_var.get()
            if vpath.is_file():
                self._vault = KeyVault.open(vpath, pw)
            else:
                self._vault = KeyVault.create(vpath, pw, scrypt_n=DEFAULT_SCRYPT_N)
            self._vault_refresh()
        except Exception as exc:
            messagebox.showerror("Vault Error", str(exc))

    def _vault_gen(self, kind: str) -> None:
        if self._vault is None:
            self._vault_open()
        assert self._vault is not None
        if kind == "sym":
            meta = self._vault.generate_symmetric_key("aes-session")
        else:
            meta = self._vault.generate_asymmetric_keypair("rsa-identity")
        self.vault_id_var.set(meta.key_id)
        self._vault_refresh()

    def _vault_rotate(self) -> None:
        try:
            assert self._vault is not None
            meta = self._vault.rotate_key(self.vault_id_var.get().strip())
            self.vault_id_var.set(meta.key_id)
            self._vault_refresh()
        except Exception as exc:
            messagebox.showerror("Rotate Error", str(exc))

    def _vault_revoke(self) -> None:
        try:
            assert self._vault is not None
            self._vault.revoke_key(self.vault_id_var.get().strip(), "Revoked from GUI")
            self._vault_refresh()
        except Exception as exc:
            messagebox.showerror("Revoke Error", str(exc))

    def _vault_refresh(self) -> None:
        if self._vault is None:
            return
        rows = [m.__dict__ for m in self._vault.list_keys()]
        self._set_text(self.vault_out, json.dumps(rows, indent=2))

    def _build_auth_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(frame, text="Auth & PKI")

        pw_box = ttk.LabelFrame(frame, text="Password Authentication (SQLite + scrypt + HMAC Tokens)", padding=8)
        pw_box.pack(fill="x", pady=(0, 8))
        ttk.Label(pw_box, text="Username:").grid(row=0, column=0, sticky="w")
        self.auth_user_var = tk.StringVar(value="alice")
        ttk.Entry(pw_box, textvariable=self.auth_user_var, width=18).grid(row=0, column=1, padx=6)
        ttk.Label(pw_box, text="Password:").grid(row=0, column=2, sticky="w")
        self.auth_pass_var = tk.StringVar(value="StrongPass#2026")
        ttk.Entry(pw_box, textvariable=self.auth_pass_var, show="*", width=20).grid(row=0, column=3, padx=6)
        ttk.Button(pw_box, text="Register", command=self._auth_register).grid(row=0, column=4, padx=4)
        ttk.Button(pw_box, text="Login & Verify Token", command=self._auth_login).grid(row=0, column=5, padx=4)

        ca_box = ttk.LabelFrame(frame, text="X.509 Certificate Authority & CRL", padding=8)
        ca_box.pack(fill="x", pady=(0, 8))
        ttk.Label(ca_box, text="Common Name:").pack(side="left")
        self.ca_cn_var = tk.StringVar(value="client-alice")
        ttk.Entry(ca_box, textvariable=self.ca_cn_var, width=20).pack(side="left", padx=6)
        ttk.Button(ca_box, text="Init CA", command=self._ca_init).pack(side="left", padx=4)
        ttk.Button(ca_box, text="Issue Cert", command=self._ca_issue).pack(side="left", padx=4)
        ttk.Button(ca_box, text="Verify Cert", command=self._ca_verify).pack(side="left", padx=4)
        ttk.Button(ca_box, text="Revoke Cert", command=self._ca_revoke).pack(side="left", padx=4)

        self.auth_out = scrolledtext.ScrolledText(frame, height=16, font=("Consolas", 10))
        self.auth_out.pack(fill="both", expand=True)

    def _ensure_pw_mgr(self) -> PasswordAuthManager:
        if self._pw_mgr is None:
            self._pw_mgr = PasswordAuthManager(self._temp_dir / "users.db", scrypt_n=DEFAULT_SCRYPT_N)
        return self._pw_mgr

    def _auth_register(self) -> None:
        try:
            mgr = self._ensure_pw_mgr()
            mgr.register_user(self.auth_user_var.get(), self.auth_pass_var.get())
            self._set_text(self.auth_out, f"Registered '{self.auth_user_var.get()}' successfully.")
        except Exception as exc:
            messagebox.showerror("Registration Error", str(exc))

    def _auth_login(self) -> None:
        try:
            mgr = self._ensure_pw_mgr()
            token = mgr.authenticate(self.auth_user_var.get(), self.auth_pass_var.get())
            claims = mgr.verify_token(token)
            self._set_text(self.auth_out, f"Token:\n{token}\n\nVerified Claims:\n{json.dumps(claims, indent=2)}")
        except Exception as exc:
            messagebox.showerror("Login Error", str(exc))

    def _ca_init(self) -> None:
        self._ca = LocalCA.create(self._temp_dir / "ca")
        self._set_text(self.auth_out, f"Initialized Local CA:\n{self._ca.ca_cert_pem.decode('utf-8')}")

    def _ca_issue(self) -> None:
        if self._ca is None:
            self._ca_init()
        assert self._ca is not None
        cn = self.ca_cn_var.get().strip()
        cert_pem, key_pem, serial = self._ca.issue_certificate(cn)
        self._issued_certs[cn] = (cert_pem, key_pem, serial)
        self._set_text(self.auth_out, f"Issued cert for '{cn}' (serial={serial})\n\n{cert_pem.decode('utf-8')}")

    def _ca_verify(self) -> None:
        try:
            assert self._ca is not None
            cn = self.ca_cn_var.get().strip()
            cert_pem, _, _ = self._issued_certs[cn]
            info = self._ca.verify_certificate(cert_pem)
            info["public_pem"] = info["public_pem"].decode("utf-8")
            self._set_text(self.auth_out, f"Certificate Valid:\n{json.dumps(info, indent=2)}")
        except Exception as exc:
            messagebox.showerror("Certificate Verification Failed", str(exc))

    def _ca_revoke(self) -> None:
        try:
            assert self._ca is not None
            cn = self.ca_cn_var.get().strip()
            _, _, serial = self._issued_certs[cn]
            self._ca.revoke_certificate(serial)
            self._set_text(self.auth_out, f"Revoked certificate '{cn}' (serial={serial}) and updated CRL.")
        except Exception as exc:
            messagebox.showerror("Revocation Error", str(exc))

    def _build_service_tab(self) -> None:
        frame = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(frame, text="Secure Services")

        srv_row = ttk.Frame(frame)
        srv_row.pack(fill="x", pady=(0, 8))
        ttk.Button(srv_row, text="Start Local TCP Service & Connect Client", command=self._svc_start_connect).pack(side="left", padx=(0, 8))
        self.svc_status = ttk.Label(srv_row, text="Status: stopped")
        self.svc_status.pack(side="left")

        msg_row = ttk.Frame(frame)
        msg_row.pack(fill="x", pady=(0, 8))
        ttk.Label(msg_row, text="Encrypted Message:").pack(side="left")
        self.svc_msg_var = tk.StringVar(value="Hello over ECDHE + AES-256-GCM SecureChannel")
        ttk.Entry(msg_row, textvariable=self.svc_msg_var, width=48).pack(side="left", padx=6)
        ttk.Button(msg_row, text="Send & Poll", command=self._svc_send_poll).pack(side="left", padx=4)
        ttk.Button(msg_row, text="Test Encrypted File Vault", command=self._svc_file_test).pack(side="left", padx=4)

        self.svc_out = scrolledtext.ScrolledText(frame, height=18, font=("Consolas", 10))
        self.svc_out.pack(fill="both", expand=True)

    def _svc_start_connect(self) -> None:
        try:
            if self._ca is None:
                self._ca = LocalCA.create(self._temp_dir / "ca")
            if self._tcp_server is None:
                srv_cert, srv_key, _ = self._ca.issue_certificate("localhost", is_server=True)
                self._tcp_server = SecureTCPServer(
                    ca=self._ca,
                    server_cert_pem=srv_cert,
                    server_key_pem=srv_key,
                    storage_dir=self._temp_dir / "tcp_storage",
                    vault_passphrase="gui-server-vault-pass",
                    vault_scrypt_n=DEFAULT_SCRYPT_N,
                )
                self._tcp_server.start()
            cli_cert, cli_key, _ = self._ca.issue_certificate("gui-operator")
            if self._tcp_client is not None:
                self._tcp_client.close()
            self._tcp_client = SecureTCPClient()
            host, port = self._tcp_server.server_address
            ack = self._tcp_client.connect(
                host=host,
                port=port,
                ca_cert_pem=self._ca.ca_cert_pem,
                suite=SUITE_ECDHE_GCM,
                auth_mode="cert",
                client_cert_pem=cli_cert,
                client_key_pem=cli_key,
            )
            self.svc_status.config(text=f"Connected to {host}:{port} as {ack['identity']} ({ack['suite']})")
            self._set_text(self.svc_out, f"Handshake complete:\n{json.dumps(ack, indent=2)}")
        except Exception as exc:
            messagebox.showerror("Service Error", str(exc))

    def _svc_send_poll(self) -> None:
        try:
            if self._tcp_client is None:
                raise CryptoSuiteError("Connect to the TCP service first")
            self._tcp_client.send_message("gui-operator", self.svc_msg_var.get())
            msgs = self._tcp_client.poll_messages()
            self._set_text(self.svc_out, f"Decrypted messages received:\n{json.dumps(msgs, indent=2)}")
        except Exception as exc:
            messagebox.showerror("Messaging Error", str(exc))

    def _svc_file_test(self) -> None:
        try:
            if self._tcp_client is None or self._tcp_server is None:
                raise CryptoSuiteError("Connect to the TCP service first")
            sample = b"Confidential telemetry report stored encrypted at rest on server disk."
            up_meta = self._tcp_client.upload_file("telemetry.txt", sample)
            downloaded = self._tcp_client.download_file("telemetry.txt")
            enc_files = list((self._temp_dir / "tcp_storage" / "files").glob("*.enc"))
            disk_sample = enc_files[0].read_text(encoding="utf-8")[:240] if enc_files else ""
            report = {
                "upload": up_meta,
                "downloaded_matches": downloaded == sample,
                "on_disk_ciphertext_preview": disk_sample,
            }
            self._set_text(self.svc_out, json.dumps(report, indent=2))
        except Exception as exc:
            messagebox.showerror("File Vault Error", str(exc))


def launch_gui() -> None:
    root = tk.Tk()
    SecureCommApp(root)
    root.mainloop()


if __name__ == "__main__":
    launch_gui()
