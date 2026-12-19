"""Empirical benchmark suite measuring cryptographic and service-layer performance."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import queue
import socket
import statistics
import tempfile
import threading
import time
import warnings
from pathlib import Path
from typing import Any, Callable

import Crypto
import cryptography

from secure_comm import block_cipher, hashing, public_key
from secure_comm.auth import LocalCA, PasswordAuthManager
from secure_comm.services import (
    SUITE_ECDHE_GCM,
    SUITE_RSA_EAX,
    SecureTCPClient,
    SecureTCPServer,
)
from secure_comm.exceptions import LegacyAlgorithmWarning
from secure_comm.services.protocol import recv_frame, send_frame

# DES, 3DES and MD5 are measured deliberately as legacy baselines.
warnings.simplefilter("ignore", LegacyAlgorithmWarning)
# Note: throughput figures are reported in MiB/s (2**20 bytes per second), labelled "MB/s".


def _time_ms(fn: Callable[[], Any], repeats: int, warmup: int = 1) -> dict[str, float]:
    for _ in range(warmup):
        fn()
    samples_ms: list[float] = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        samples_ms.append((time.perf_counter() - t0) * 1000.0)
    return {
        "mean_ms": round(statistics.mean(samples_ms), 4),
        "median_ms": round(statistics.median(samples_ms), 4),
        "min_ms": round(min(samples_ms), 4),
        "max_ms": round(max(samples_ms), 4),
        "repeats": repeats,
    }


def _throughput_mb_s(fn: Callable[[], Any], payload_bytes: int, target_total_bytes: int = 16 * 1024 * 1024) -> float:
    fn()
    iters = max(3, min(400, target_total_bytes // max(1, payload_bytes)))
    t0 = time.perf_counter()
    for _ in range(iters):
        fn()
    elapsed = time.perf_counter() - t0
    return round((payload_bytes * iters) / (1024 * 1024 * elapsed), 2)


def benchmark_symmetric() -> dict[str, Any]:
    sizes = [1024, 16384, 262144, 1048576, 4194304]
    algs = [
        block_cipher.AES_256_GCM,
        block_cipher.AES_128_EAX,
        block_cipher.AES_256_EAX,
        block_cipher.DES3_CBC,
        block_cipher.DES_CBC,
    ]
    results: dict[str, Any] = {"payload_sizes_bytes": sizes, "algorithms": {}}
    for alg in algs:
        key = block_cipher.generate_key(alg)
        enc_tp: dict[str, float] = {}
        dec_tp: dict[str, float] = {}
        for sz in sizes:
            data = os.urandom(sz)
            pkt = block_cipher.encrypt(key, data, algorithm=alg)
            target = 2 * 1024 * 1024 if alg in block_cipher.LEGACY_ALGORITHMS else 16 * 1024 * 1024
            enc_tp[str(sz)] = _throughput_mb_s(lambda d=data, a=alg, k=key: block_cipher.encrypt(k, d, algorithm=a), sz, target)
            dec_tp[str(sz)] = _throughput_mb_s(lambda p=pkt, k=key: block_cipher.decrypt(k, p), sz, target)
        results["algorithms"][alg] = {"encrypt_mb_s": enc_tp, "decrypt_mb_s": dec_tp}

    # Threaded EncryptionWorker throughput
    worker_results: dict[str, Any] = {}
    for label, count, msg_size in [("1000x1KB", 1000, 1024), ("100x64KB", 100, 65536)]:
        msgs = [os.urandom(msg_size) for _ in range(count)]
        pt_q: queue.Queue = queue.Queue()
        ct_q: queue.Queue = queue.Queue()
        w = block_cipher.EncryptionWorker(pt_q, ct_q, algorithm=block_cipher.AES_128_EAX)
        t0 = time.perf_counter()
        w.start()
        for m in msgs:
            pt_q.put(m)
        pt_q.put(None)
        w.join()
        elapsed = time.perf_counter() - t0
        total_mb = (count * msg_size) / (1024 * 1024)
        worker_results[label] = {
            "messages": count,
            "msg_bytes": msg_size,
            "elapsed_ms": round(elapsed * 1000.0, 2),
            "throughput_mb_s": round(total_mb / elapsed, 2),
        }
    results["worker_queue"] = worker_results
    return results


def benchmark_asymmetric() -> dict[str, Any]:
    msg = os.urandom(256)
    secret = os.urandom(32)

    rsa2048 = public_key.generate_rsa_keypair(2048)
    rsa3072 = public_key.generate_rsa_keypair(3072)
    ecc256_a = public_key.generate_ecc_keypair("P-256")
    ecc256_b = public_key.generate_ecc_keypair("P-256")

    rsa2048_ct = public_key.rsa_encrypt(rsa2048.public_pem, secret)
    rsa2048_sig = public_key.rsa_sign(rsa2048.private_pem, msg)
    rsa3072_ct = public_key.rsa_encrypt(rsa3072.public_pem, secret)
    rsa3072_sig = public_key.rsa_sign(rsa3072.private_pem, msg)
    ecc_sig = public_key.ecc_sign(ecc256_a.private_pem, msg)

    return {
        "RSA-2048": {
            "keygen": _time_ms(lambda: public_key.generate_rsa_keypair(2048), repeats=5, warmup=1),
            "encrypt_or_kex": _time_ms(lambda: public_key.rsa_encrypt(rsa2048.public_pem, secret), repeats=30),
            "decrypt": _time_ms(lambda: public_key.rsa_decrypt(rsa2048.private_pem, rsa2048_ct), repeats=20),
            "sign": _time_ms(lambda: public_key.rsa_sign(rsa2048.private_pem, msg), repeats=20),
            "verify": _time_ms(lambda: public_key.rsa_verify(rsa2048.public_pem, msg, rsa2048_sig), repeats=30),
        },
        "RSA-3072": {
            "keygen": _time_ms(lambda: public_key.generate_rsa_keypair(3072), repeats=3, warmup=0),
            "encrypt_or_kex": _time_ms(lambda: public_key.rsa_encrypt(rsa3072.public_pem, secret), repeats=20),
            "decrypt": _time_ms(lambda: public_key.rsa_decrypt(rsa3072.private_pem, rsa3072_ct), repeats=15),
            "sign": _time_ms(lambda: public_key.rsa_sign(rsa3072.private_pem, msg), repeats=15),
            "verify": _time_ms(lambda: public_key.rsa_verify(rsa3072.public_pem, msg, rsa3072_sig), repeats=20),
        },
        "ECC-P256": {
            "keygen": _time_ms(lambda: public_key.generate_ecc_keypair("P-256"), repeats=30),
            "encrypt_or_kex": _time_ms(
                lambda: public_key.ecdh_derive_shared_key(ecc256_a.private_pem, ecc256_b.public_pem, b"salt"),
                repeats=30,
            ),
            "decrypt": _time_ms(
                lambda: public_key.ecdh_derive_shared_key(ecc256_b.private_pem, ecc256_a.public_pem, b"salt"),
                repeats=30,
            ),
            "sign": _time_ms(lambda: public_key.ecc_sign(ecc256_a.private_pem, msg), repeats=30),
            "verify": _time_ms(lambda: public_key.ecc_verify(ecc256_a.public_pem, msg, ecc_sig), repeats=30),
        },
    }


def benchmark_hashing_and_kdf() -> dict[str, Any]:
    sizes = [16384, 262144, 1048576, 4194304]
    hash_tp: dict[str, dict[str, float]] = {alg: {} for alg in ["MD5", "SHA-256", "SHA-512", "HMAC-SHA256"]}
    hmac_key = os.urandom(32)
    for sz in sizes:
        data = os.urandom(sz)
        hash_tp["MD5"][str(sz)] = _throughput_mb_s(lambda d=data: hashing.hash_bytes(d, hashing.MD5), sz)
        hash_tp["SHA-256"][str(sz)] = _throughput_mb_s(lambda d=data: hashing.hash_bytes(d, hashing.SHA_256), sz)
        hash_tp["SHA-512"][str(sz)] = _throughput_mb_s(lambda d=data: hashing.hash_bytes(d, hashing.SHA_512), sz)
        hash_tp["HMAC-SHA256"][str(sz)] = _throughput_mb_s(lambda d=data: hashing.compute_hmac(hmac_key, d, hashing.SHA_256), sz)

    scrypt_latencies: dict[str, Any] = {}
    salt = os.urandom(16)
    for n in [4096, 8192, 16384, 32768, 65536]:
        scrypt_latencies[str(n)] = _time_ms(
            lambda cost=n: hashlib.scrypt(b"benchmark-passphrase", salt=salt, n=cost, r=8, p=1, maxmem=128 * 1024 * 1024, dklen=32),
            repeats=5,
            warmup=1,
        )

    return {"payload_sizes_bytes": sizes, "hash_throughput_mb_s": hash_tp, "scrypt_latency": scrypt_latencies}


def benchmark_services() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="scs_bench_") as tmp:
        root = Path(tmp)
        ca = LocalCA.create(root / "ca")
        srv_cert, srv_key, _ = ca.issue_certificate("localhost", is_server=True)
        cli_cert, cli_key, _ = ca.issue_certificate("bench-client")
        pw_mgr = PasswordAuthManager(root / "users.db", scrypt_n=1024)
        pw_mgr.register_user("bench", "BenchPass#2026")
        server = SecureTCPServer(
            ca=ca,
            server_cert_pem=srv_cert,
            server_key_pem=srv_key,
            storage_dir=root / "storage",
            vault_passphrase="bench-vault-passphrase",
            password_auth=pw_mgr,
            vault_scrypt_n=1024,
        )
        server.start()

        # Plaintext loopback JSON echo server for RTT overhead baseline
        echo_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_sock.bind(("127.0.0.1", 0))
        echo_sock.listen(4)
        echo_port = echo_sock.getsockname()[1]
        echo_running = True

        def _echo_loop() -> None:
            conn, _ = echo_sock.accept()
            with conn:
                while echo_running:
                    try:
                        frame = recv_frame(conn)
                    except Exception:
                        break
                    send_frame(conn, {"type": "PONG", "ts": frame.get("ts", 0)})

        echo_t = threading.Thread(target=_echo_loop, daemon=True)
        echo_t.start()

        try:
            host, port = server.server_address

            def _hs_ecdhe() -> None:
                c = SecureTCPClient()
                c.connect(host, port, ca.ca_cert_pem, suite=SUITE_ECDHE_GCM, auth_mode="cert", client_cert_pem=cli_cert, client_key_pem=cli_key)
                c.close()

            def _hs_rsa() -> None:
                c = SecureTCPClient()
                c.connect(host, port, ca.ca_cert_pem, suite=SUITE_RSA_EAX, auth_mode="password", username="bench", password="BenchPass#2026")
                c.close()

            hs_ecdhe = _time_ms(_hs_ecdhe, repeats=15, warmup=2)
            hs_rsa = _time_ms(_hs_rsa, repeats=15, warmup=2)

            plain_conn = socket.create_connection(("127.0.0.1", echo_port), timeout=5.0)
            def _plain_ping() -> None:
                send_frame(plain_conn, {"type": "PING", "ts": 1})
                recv_frame(plain_conn)
            rtt_plain = _time_ms(_plain_ping, repeats=100, warmup=5)
            plain_conn.close()

            c_gcm = SecureTCPClient()
            c_gcm.connect(host, port, ca.ca_cert_pem, suite=SUITE_ECDHE_GCM, auth_mode="cert", client_cert_pem=cli_cert, client_key_pem=cli_key)
            rtt_gcm = _time_ms(c_gcm.ping, repeats=100, warmup=5)

            blob_1mb = os.urandom(1024 * 1024)
            file_up = _time_ms(lambda: c_gcm.upload_file("bench_1mb.bin", blob_1mb), repeats=5, warmup=1)
            file_down = _time_ms(lambda: c_gcm.download_file("bench_1mb.bin"), repeats=5, warmup=1)
            c_gcm.close()

            c_eax = SecureTCPClient()
            c_eax.connect(host, port, ca.ca_cert_pem, suite=SUITE_RSA_EAX, auth_mode="password", username="bench", password="BenchPass#2026")
            rtt_eax = _time_ms(c_eax.ping, repeats=100, warmup=5)
            c_eax.close()

            return {
                "handshake": {"ECDHE-P256-AES256-GCM_Cert": hs_ecdhe, "RSA-OAEP-AES128-EAX_Password": hs_rsa},
                "message_rtt": {"Plaintext_Baseline": rtt_plain, "AES-256-GCM_Record": rtt_gcm, "AES-128-EAX_Record": rtt_eax},
                "file_1mb_vault": {"upload": file_up, "download": file_down},
            }
        finally:
            echo_running = False
            echo_sock.close()
            server.stop()
            pw_mgr.close()


def _write_summary_csv(results: dict[str, Any], csv_path: Path) -> None:
    rows: list[list[Any]] = [["category", "item", "metric", "value", "unit"]]
    for alg, info in results["symmetric"]["algorithms"].items():
        for sz, val in info["encrypt_mb_s"].items():
            rows.append(["symmetric_encrypt", f"{alg} ({sz}B)", "throughput", val, "MB/s"])
        for sz, val in info["decrypt_mb_s"].items():
            rows.append(["symmetric_decrypt", f"{alg} ({sz}B)", "throughput", val, "MB/s"])
    for label, info in results["symmetric"]["worker_queue"].items():
        rows.append(["encryption_worker", label, "throughput", info["throughput_mb_s"], "MB/s"])
    for alg, ops in results["asymmetric"].items():
        for op, stats in ops.items():
            rows.append(["asymmetric", f"{alg} {op}", "median_latency", stats["median_ms"], "ms"])
    for alg, sizes_map in results["hashing"]["hash_throughput_mb_s"].items():
        for sz, val in sizes_map.items():
            rows.append(["hashing", f"{alg} ({sz}B)", "throughput", val, "MB/s"])
    for cost_n, stats in results["hashing"]["scrypt_latency"].items():
        rows.append(["scrypt_kdf", f"N={cost_n}", "median_latency", stats["median_ms"], "ms"])
    for name, stats in results["services"]["handshake"].items():
        rows.append(["tcp_handshake", name, "median_latency", stats["median_ms"], "ms"])
    for name, stats in results["services"]["message_rtt"].items():
        rows.append(["tcp_rtt", name, "median_latency", stats["median_ms"], "ms"])
    for op, stats in results["services"]["file_1mb_vault"].items():
        rows.append(["tcp_file_1mb", op, "median_latency", stats["median_ms"], "ms"])

    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerows(rows)


def main() -> int:
    out_dir = Path(__file__).resolve().parents[1] / "benchmarks"
    out_dir.mkdir(parents=True, exist_ok=True)

    print("Running empirical benchmarks...")
    results: dict[str, Any] = {
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor() or platform.machine(),
            "cpu_count": os.cpu_count(),
            "pycryptodome_version": Crypto.__version__,
            "cryptography_version": cryptography.__version__,
        },
        "symmetric": benchmark_symmetric(),
        "asymmetric": benchmark_asymmetric(),
        "hashing": benchmark_hashing_and_kdf(),
        "services": benchmark_services(),
    }

    json_path = out_dir / "results.json"
    csv_path = out_dir / "summary.csv"
    json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    _write_summary_csv(results, csv_path)
    print(f"Benchmarks complete. Saved:\n  {json_path}\n  {csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
