# Secure Communication Suite (CSE461)

A modular Python cryptographic and network-security suite built for Ain Shams University CSE461 (Cryptography and Security, CHEP Fall 2026).

## Architecture Overview

The codebase is organized under `src/secure_comm/`:

* `block_cipher.py`: Symmetric encryption (`AES-256-GCM`, `AES-256-EAX`, `AES-128-EAX`, and legacy `3DES-CBC` / `DES-CBC` for comparison), authenticated chunked file encryption, and fixed multi-threaded `EncryptionWorker` / `DecryptionWorker` queue pipelines.
* `public_key.py`: Asymmetric primitives (`RSA-2048`/`3072` with OAEP-SHA256 and PSS-SHA256; `ECC P-256`/`P-384` with ECDH + HKDF-SHA256 and deterministic ECDSA) plus unified hybrid encryption envelopes.
* `hashing.py`: `SHA-256`, `SHA-512`, legacy `MD5`, constant-time digest verification, `HMAC-SHA256` authentication, and file integrity manifests.
* `key_manager.py`: Passphrase-protected `KeyVault` using `scrypt` key derivation, HKDF split keys, per-entry AES-256-GCM encryption bound to metadata AAD, vault-wide HMAC tamper protection, key rotation/revocation, and signed key distribution envelopes.
* `auth.py`: Thread-safe SQLite `PasswordAuthManager` (`scrypt` salted hashes, account lockout, HMAC-SHA256 tokens, JTI revocation) and `LocalCA` / `CertificateAuthenticator` (ECDSA P-256 X.509 Certificate Authority, CRL revocation, and single-use challenge-response).
* `services/`:
    * `protocol.py`: Length-prefixed JSON framing, HKDF directional session key derivation, and `SecureChannel` with monotonic sequence numbers and AEAD verification.
    * `tcp_server.py` & `tcp_client.py`: Mutual-authenticated encrypted messaging and encrypted-at-rest file storage (KEK/DEK key wrapping).
    * `http_service.py`: Multi-threaded HTTP API with hybrid-encrypted payloads, per-session HMAC request signing, clock-skew bounds, and anti-replay nonces.
* `cli.py` & `gui.py`: Command-line interface and six-tab `tkinter` desktop workbench.

## Setup

Python 3.11 or newer is required. Run these from the folder that contains `secure_comm_suite` (on Windows, use `py` if `python` is not on PATH):

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r secure_comm_suite\requirements.txt
.venv\Scripts\python -m pip install -e secure_comm_suite
```

## Running Tests, Demo, and Benchmarks

```powershell
# 60 unit, known-answer, integration, and adversarial security tests
.venv\Scripts\python -m pytest secure_comm_suite\tests -v

# End-to-end walkthrough of all six user stories
.venv\Scripts\python secure_comm_suite\scripts\demo_end_to_end.py

# Re-run empirical performance benchmarks (outputs to benchmarks/, figures in MiB/s)
.venv\Scripts\python secure_comm_suite\scripts\run_benchmarks.py
```

## Secure TCP Service from the CLI

```powershell
# 1. The CA administrator creates the CA and issues certificates (needs ca_key.pem).
#    A server certificate is valid only for its --cn (add more names with --san, e.g.
#    --san files.example --san 10.0.0.5); a "localhost" certificate also covers 127.0.0.1 and ::1.
.venv\Scripts\python -m secure_comm auth init-ca --ca-dir demo\ca
.venv\Scripts\python -m secure_comm auth issue-cert --ca-dir demo\ca --cn localhost --server --out-dir demo\certs
.venv\Scripts\python -m secure_comm auth issue-cert --ca-dir demo\ca --cn alice --out-dir demo\certs
.venv\Scripts\python -m secure_comm auth issue-cert --ca-dir demo\ca --cn bob --out-dir demo\certs

# 2. Everyone else gets only the public trust files: ca_cert.pem and crl.pem (never ca_key.pem).
mkdir demo\trust
copy demo\ca\ca_cert.pem demo\trust\
copy demo\ca\crl.pem demo\trust\

# 3. Server (terminal 1) and clients (terminal 2). The client checks that the server
#    certificate was issued for the host it dials (use --server-name to override).
#    The server prompts for its vault passphrase (or pass --vault-pass).
.venv\Scripts\python -m secure_comm service tcp-server --ca-dir demo\trust --cert demo\certs\localhost.crt.pem --key demo\certs\localhost.key.pem --storage-dir demo\store
.venv\Scripts\python -m secure_comm service tcp-client --host localhost --ca-dir demo\trust --cert demo\certs\alice.crt.pem --key demo\certs\alice.key.pem --send-to bob --message "hello" --upload notes.txt --list
.venv\Scripts\python -m secure_comm service tcp-client --host localhost --ca-dir demo\trust --cert demo\certs\bob.crt.pem --key demo\certs\bob.key.pem --poll --download notes.txt --out received.txt
```

## Key Sharing and the Secure HTTP API

Alice shares a vault session key with Bob in a signed, hybrid-encrypted, single-use envelope. Each `gen-key` command prints the new key's `key_id`; use those values for the `<...>` placeholders (`vault ... list` shows them again). The vault passphrase is prompted for each command.

```powershell
# 1. Each partner creates a vault and an ECC P-256 identity keypair (prints its key_id).
.venv\Scripts\python -m secure_comm vault --vault alice.json init
.venv\Scripts\python -m secure_comm vault --vault bob.json init
.venv\Scripts\python -m secure_comm vault --vault alice.json gen-key --label alice-id --key-type asymmetric
.venv\Scripts\python -m secure_comm vault --vault bob.json gen-key --label bob-id --key-type asymmetric

# 2. They exchange public keys (compare the printed fingerprints out-of-band).
.venv\Scripts\python -m secure_comm vault --vault alice.json export-pub --key-id <alice-id key_id> --pem-out alice_pub.pem
.venv\Scripts\python -m secure_comm vault --vault bob.json export-pub --key-id <bob-id key_id> --pem-out bob_pub.pem

# 3. Alice creates a session key and sends it to Bob in a signed envelope.
.venv\Scripts\python -m secure_comm vault --vault alice.json gen-key --label session
.venv\Scripts\python -m secure_comm vault --vault alice.json share-key --session-key-id <session key_id> --signing-key-id <alice-id key_id> --recipient-pub bob_pub.pem --out envelope.json

# 4. Bob verifies and opens it; opening the same envelope again is rejected as a replay.
.venv\Scripts\python -m secure_comm vault --vault bob.json receive-key --envelope envelope.json --recipient-key-id <bob-id key_id> --sender-pub alice_pub.pem
```

> ```powershell
> 
> # HTTP API: the server prints its key fingerprint; the client must pin it
> .venv\Scripts\python -m secure_comm auth register --db users.db --username carol
> .venv\Scripts\python -m secure_comm service http-server --db users.db --key-file http_server_key.pem
> .venv\Scripts\python -m secure_comm service http-client --fingerprint <printed fingerprint> --username carol --create-title "Lab key" --create-data "{\"k\": 1}" --list
> 
> # Desktop GUI or CLI help
> .venv\Scripts\python -m secure_comm --gui
> .venv\Scripts\python -m secure_comm --help
> ```

Passwords and vault passphrases are prompted securely when they are not given on the command line.

## Security Notes

* **Mutual authentication without relay.** The client's certificate signature covers the server challenge *and* the session transcript hash (both nonces, both ephemeral keys or the wrapped premaster, and the server certificate), so a login cannot be relayed through a rogue server. The client also checks the server certificate's subjectAltName against the host it dialled; server certificates name only the hosts they were issued for, so a certificate for another host is refused even on localhost.
* **Trust anchors only.** Clients, servers and `verify-cert` load `ca_cert.pem` and `crl.pem` with `LocalCA.load_trust()`; only issuing and revoking need `ca_key.pem`.
* Client certificates must carry the `CLIENT_AUTH` EKU and server certificates the `SERVER_AUTH` EKU; a certificate issued for one role is rejected in the other. Authentication failures are reported to the client over the encrypted channel.
* ECDSA signatures use deterministic RFC 6979 nonces (verified against the RFC 6979 P-256 test vector). AES-GCM and AES-EAX are verified against published known-answer vectors.
* Encrypted files carry a random file ID; the whole header is bound into every chunk's AAD, so chunks cannot be spliced between files, reordered, or truncated. `decrypt_file` only moves plaintext into place after every chunk verifies.
* The TCP file vault encrypts each file under its own DEK wrapped by a vault KEK; the file index (names, owners, digests) is itself encrypted and authenticated. An expired KEK is rotated automatically and older files stay readable. Uploads are limited to 8 MiB per file. Any authenticated user may read a stored file (shared team vault); only the owner may replace it. Queued chat messages are held in server memory (never on disk) until the recipient polls.
* Passwords: salted scrypt, constant-time comparison, and progressive lockout (5 failures lock the account for 60 s, doubling on each further lockout up to 1 h).
* Key-distribution envelopes are single-use: their IDs are recorded in a MAC-protected replay cache inside the recipient's vault.
* MD5, DES and 3DES remain available only as comparison baselines and raise `LegacyAlgorithmWarning` when used.
* `SecureHTTPClient(base_url, expected_server_fingerprint=...)` pins the HTTP server's public key; the CLI `http-client` always requires the pin.
* Known limitations: vault and index files can be rolled back to an older copy by someone with disk access (no monotonic counter); the CA private key and the HTTP server key are stored unencrypted on disk; one OS thread per TCP client.