#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Comprehensive offline unit & sandbox loopback tests for chaos_bench.py (23 test suites)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import http.server
import io
import json
import os
import re
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_DIR = Path(os.path.realpath(__file__)).parent.parent
if str(REPO_DIR) not in sys.path:
    sys.path.insert(0, str(REPO_DIR))

import chaos_bench as cb  # noqa: E402


class _CustomTestServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def handle_error(self, request, client_address) -> None:
        return


def _join_ip(*octets: int) -> str:
    return ".".join(str(o) for o in octets)


class TestChaosBench(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1-4. Hard Safety Gate (Zero-Byte Live Port & Non-Loopback Shield)
    # ------------------------------------------------------------------

    def test_01_safety_gate_blocks_external_lan_ipv6_and_schemes(self) -> None:
        lan_a = _join_ip(192, 168, 1, 20)
        lan_b = _join_ip(10, 0, 0, 5)
        lan_c = _join_ip(172, 16, 0, 1)
        doc_pub = _join_ip(198, 51, 100, 10)
        forbidden_targets = [
            "",
            "   ",
            "http://example.com:25000/health",
            "http://api.example.org:25000/",
            f"http://{doc_pub}:25000/health",
            f"http://{lan_a}:25000/health",
            f"http://{lan_b}:25000/health",
            f"http://{lan_c}:25000/health",
            "http://0.0.0.0:25000/health",
            "http://127.0.0.2:25000/health",
            "http://[::1]:25000/health",
            "::1:25000",
            "https://127.0.0.1:25000/health",
            "ws://127.0.0.1:25000/health",
            "ftp://127.0.0.1:25000/file",
            "http://127.0.0.1@example.com:25000/health",
            "http://usr:pwd@127.0.0.1:25000/health",
            "http://127.0.0.1/health",
            "http://127.0.0.1:80/health",
            "http://127.0.0.1:70000/health",
            (lan_a, 25000),
            ("0.0.0.0", 25000),
        ]
        for bad in forbidden_targets:
            with self.subTest(target=bad):
                with self.assertRaises(cb.SafetyGateError):
                    cb.assert_safe_sandbox_target(bad)

    def test_02_safety_gate_blocks_all_protected_live_ports(self) -> None:
        mandated_live_ports = (
            8790,
            8792,
            8793,
            8795,
            8796,
            8797,
            8798,
            8799,
            8801,
            8803,
            8804,
            9090,
            18080,
            8188,
            8806,
            8807,
            18088,
        )
        for p in mandated_live_ports:
            self.assertIn(p, cb.PROTECTED_LIVE_PORTS)
            with self.subTest(port=p, mode="direct"):
                with self.assertRaises(cb.SafetyGateError):
                    cb.assert_safe_sandbox_target(f"http://127.0.0.1:{p}/health")
            with self.subTest(port=p, mode="override_attempt"):
                with self.assertRaises(cb.SafetyGateError):
                    cb.assert_safe_sandbox_target(f"http://127.0.0.1:{p}/health", sandbox_port=p)
                with self.assertRaises(cb.SafetyGateError):
                    cb.assert_safe_sandbox_target(("localhost", p), sandbox_port=p)

    def test_03_safety_gate_high_port_and_explicit_sandbox_lock(self) -> None:
        with self.assertRaises(cb.SafetyGateError):
            cb.assert_safe_sandbox_target("http://127.0.0.1:15432/health")

        h, p, path = cb.assert_safe_sandbox_target(
            "http://127.0.0.1:15432/api/ping?x=1", sandbox_port=15432
        )
        self.assertEqual((h, p, path), ("127.0.0.1", 15432, "/api/ping?x=1"))

        with self.assertRaises(cb.SafetyGateError):
            cb.assert_safe_sandbox_target("http://127.0.0.1:25001/health", sandbox_port=25002)

        self.assertEqual(
            cb.assert_safe_sandbox_target("http://127.0.0.1:24567/health"),
            ("127.0.0.1", 24567, "/health"),
        )
        self.assertEqual(
            cb.assert_safe_sandbox_target("http://LOCALHOST:34567/v1"),
            ("localhost", 34567, "/v1"),
        )

    def test_04_zero_bytes_transmitted_on_safety_violation(self) -> None:
        lan_ip = _join_ip(192, 168, 1, 20)
        with mock.patch("socket.socket", side_effect=AssertionError("Socket must NOT open!")) as m_sock, mock.patch(
            "http.client.HTTPConnection", side_effect=AssertionError("HTTPConnection must NOT open!")
        ) as m_http:
            with self.assertRaises(cb.SafetyGateError):
                cb.run_load_test("http://127.0.0.1:8799/state", total_requests=10, concurrency=2)
            with self.assertRaises(cb.SafetyGateError):
                cb.run_chaos_fuzz("127.0.0.1", 18080)
            with self.assertRaises(cb.SafetyGateError):
                cb.run_chaos_fuzz(url=f"http://{lan_ip}:25000/health")
            with self.assertRaises(cb.SafetyGateError):
                cb._raw_tcp_send_recv("127.0.0.1", 8796, b"GET / HTTP/1.1\r\n\r\n")

            self.assertEqual(m_sock.call_count, 0)
            self.assertEqual(m_http.call_count, 0)

    # ------------------------------------------------------------------
    # 5-7. Exact Percentile Mathematics, Histogram & Resource Telemetry
    # ------------------------------------------------------------------

    def test_05_percentile_exact_linear_interpolation_math(self) -> None:
        self.assertEqual(cb.compute_percentile([], 50.0), 0.0)
        self.assertEqual(cb.compute_percentile([42.25], 99.0), 42.25)
        self.assertAlmostEqual(cb.compute_percentile([10.0, 20.0], 50.0), 15.0, places=6)
        self.assertAlmostEqual(cb.compute_percentile([10.0, 20.0], 90.0), 19.0, places=6)

        grid = [float(i) for i in range(101)]
        for pct in (0.0, 50.0, 90.0, 95.0, 99.0, 99.9, 100.0):
            self.assertAlmostEqual(cb.compute_percentile(grid, pct), pct, places=6)

        skewed = [0.5] * 90 + [2.0] * 5 + [8.0] * 4 + [50.0]
        st = cb.compute_latency_stats(skewed)
        self.assertEqual(st["count"], 100)
        self.assertLessEqual(st["min"], st["p50"])
        self.assertLessEqual(st["p50"], st["p90"])
        self.assertLessEqual(st["p90"], st["p95"])
        self.assertLessEqual(st["p95"], st["p99"])
        self.assertLessEqual(st["p99"], st["p99_9"])
        self.assertLessEqual(st["p99_9"], st["max"])

        for bad_pct in (-0.1, 100.1, float("nan")):
            with self.assertRaises(ValueError):
                cb.compute_percentile([1.0, 2.0], bad_pct)

    def test_06_histogram_bucket_conservation_and_overflow_handling(self) -> None:
        samples = [0.4 + (i % 20) * 0.15 for i in range(200)] + [120.0]
        hist = cb.build_latency_histogram(samples, bins=16)
        self.assertEqual(len(hist["buckets"]), 16)
        total_bucketed = sum(b["count"] for b in hist["buckets"])
        self.assertEqual(total_bucketed, len(samples))
        self.assertGreaterEqual(hist["overflow_count"], 1)
        self.assertTrue(hist["buckets"][-1]["is_overflow"])

    def test_07_process_resource_telemetry_and_leak_delta(self) -> None:
        snap = cb.snapshot_process_resources()
        self.assertGreaterEqual(snap["active_threads"], 1)
        if os.name == "nt":
            self.assertGreater(snap["os_handles"], 20)
            self.assertGreater(snap["rss_bytes"], 1_000_000)

        fake_before = {"active_threads": 2, "os_handles": 100, "rss_bytes": 10 * 1048576, "private_bytes": 8 * 1048576}
        fake_after = {"active_threads": 9, "os_handles": 180, "rss_bytes": 14 * 1048576, "private_bytes": 11 * 1048576}
        delta = cb.compute_resource_delta(fake_before, fake_after, thread_leak_threshold=2, handle_leak_threshold=40)
        self.assertEqual(delta["thread_delta"], 7)
        self.assertEqual(delta["handle_delta"], 80)
        self.assertAlmostEqual(delta["rss_delta_mb"], 4.0, places=2)
        self.assertTrue(delta["thread_leak_suspected"])
        self.assertTrue(delta["handle_leak_suspected"])

    # ------------------------------------------------------------------
    # 8-9. High-Concurrency Load Benchmark Engine
    # ------------------------------------------------------------------

    def test_08_load_test_high_concurrency_keepalive_stats(self) -> None:
        with cb.ReferenceSandboxHarness() as sbx:
            url = f"http://127.0.0.1:{sbx.port}{sbx.bench_path}"
            res = cb.run_load_test(
                url,
                sandbox_port=sbx.port,
                total_requests=120,
                concurrency=12,
                headers=sbx.bench_headers,
                keep_alive=True,
                warmup_requests=4,
            )
            self.assertEqual(res["total_requests"], 120)
            self.assertEqual(res["success_2xx"], 120)
            self.assertEqual(res["error_count"], 0)
            self.assertEqual(res["timeout_count"], 0)
            self.assertEqual(res["status_codes"], {"200": 120})
            self.assertGreater(res["qps"], 20.0)
            self.assertGreater(res["requests_reused"], 50)
            self.assertFalse(res["resource_delta"]["thread_leak_suspected"])

    def test_09_load_test_non_2xx_and_timeout_accounting(self) -> None:
        port = cb.allocate_sandbox_port()

        class _MixedHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args):  # noqa: A002
                return

            def do_GET(self) -> None:
                if self.path == "/slow":
                    time.sleep(0.20)
                    body = b"late"
                    self.send_response(200)
                else:
                    body = b"denied"
                    self.send_response(401)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except OSError:
                    pass

        srv = _CustomTestServer(("127.0.0.1", port), _MixedHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            r_401 = cb.run_load_test(
                f"http://127.0.0.1:{port}/denied",
                sandbox_port=port,
                total_requests=16,
                concurrency=4,
                warmup_requests=0,
            )
            self.assertEqual(r_401["total_requests"], 16)
            self.assertEqual(r_401["success_2xx"], 0)
            self.assertEqual(r_401["http_non_2xx"], 16)
            self.assertEqual(r_401["error_count"], 16)
            self.assertEqual(r_401["status_codes"].get("401"), 16)

            r_to = cb.run_load_test(
                f"http://127.0.0.1:{port}/slow",
                sandbox_port=port,
                total_requests=4,
                concurrency=2,
                timeout=0.05,
                warmup_requests=0,
            )
            self.assertEqual(r_to["total_requests"], 4)
            self.assertEqual(r_to["timeout_count"], 4)
            self.assertEqual(r_to["error_count"], 4)
        finally:
            srv.shutdown()
            th.join(timeout=3)
            srv.server_close()
            self.assertTrue(cb.verify_port_closed("127.0.0.1", port))

    # ------------------------------------------------------------------
    # 10-12. 8-Vector Malformed-Packet & Chaos Fault-Injection Suite
    # ------------------------------------------------------------------

    def test_10_chaos_vectors_1_to_4_malformed_protocol_and_slow_clen(self) -> None:
        with cb.ReferenceSandboxHarness() as sbx:
            res = cb.run_chaos_fuzz(
                "127.0.0.1",
                sbx.port,
                sandbox_port=sbx.port,
                health_path=sbx.health_path,
                protected_path=sbx.protected_path,
                post_path=sbx.post_path,
                auth_header_name=sbx.auth_header_name,
                valid_token=sbx.token,
            )
            by_id = {v["id"]: v for v in res["vectors"]}
            for vid in (
                "01_oversized_request_line",
                "02_malformed_binary_headers",
                "03_truncated_half_packet_rst_fin",
                "04_oversized_clen_no_body",
            ):
                self.assertIn(vid, by_id)
                self.assertTrue(by_id[vid]["passed"], by_id[vid])

    def test_11_chaos_vectors_5_to_8_security_shield_and_post_health(self) -> None:
        with cb.ReferenceSandboxHarness() as sbx:
            res = cb.run_chaos_fuzz(
                "127.0.0.1",
                sbx.port,
                sandbox_port=sbx.port,
                health_path=sbx.health_path,
                protected_path=sbx.protected_path,
                post_path=sbx.post_path,
                auth_header_name=sbx.auth_header_name,
                valid_token=sbx.token,
            )
            self.assertTrue(res["survived"])
            self.assertEqual(res["post_chaos_health"], 200)
            self.assertEqual(res["vectors_total"], 8)
            self.assertEqual(res["vectors_passed"], 8)
            by_id = {v["id"]: v for v in res["vectors"]}
            for vid in (
                "05_path_traversal_double_encode",
                "06_cors_dns_rebinding",
                "07_auth_storm_missing_wrong_token",
                "08_post_chaos_health_probe",
            ):
                self.assertTrue(by_id[vid]["passed"], by_id[vid])

    def test_12_chaos_fuzzer_catches_insecure_or_crashing_server(self) -> None:
        port = cb.allocate_sandbox_port()

        class _VulnerableDummyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args):  # noqa: A002
                return

            def do_GET(self) -> None:
                if ".." in self.path or "%2e" in self.path.lower():
                    self.send_response(500)
                    self.send_header("Content-Length", "5")
                    self.end_headers()
                    self.wfile.write(b"crash")
                    return
                body = b'{"ok":true,"leaked":"secret"}'
                self.send_response(200)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                self.send_response(500)
                self.send_header("Content-Length", "3")
                self.end_headers()
                self.wfile.write(b"err")

        srv = _CustomTestServer(("127.0.0.1", port), _VulnerableDummyHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            res = cb.run_chaos_fuzz("127.0.0.1", port, sandbox_port=port)
            self.assertFalse(res["survived"])
            by_id = {v["id"]: v for v in res["vectors"]}
            self.assertFalse(by_id["05_path_traversal_double_encode"]["passed"])
            self.assertFalse(by_id["06_cors_dns_rebinding"]["passed"])
            self.assertFalse(by_id["07_auth_storm_missing_wrong_token"]["passed"])
        finally:
            srv.shutdown()
            th.join(timeout=3)
            srv.server_close()
            self.assertTrue(cb.verify_port_closed("127.0.0.1", port))

    # ------------------------------------------------------------------
    # 13-14. Sandbox Isolation, 0 Residual Ports & Zero Bytecode Hygiene
    # ------------------------------------------------------------------

    def test_13_all_sandbox_harnesses_release_ports_and_clean_temp_dirs(self) -> None:
        harness_classes = [cb.ReferenceSandboxHarness, cb.SqliteRestSandboxHarness]
        for h_cls in harness_classes:
            with self.subTest(harness=h_cls.name):
                h = h_cls()
                with h:
                    sbx_port = h.port
                    sbx_root = h.root
                    self.assertGreaterEqual(sbx_port, cb.MIN_SANDBOX_PORT)
                    self.assertNotIn(sbx_port, cb.PROTECTED_LIVE_PORTS)
                    self.assertTrue(cb.is_port_listening("127.0.0.1", sbx_port))
                    self.assertTrue(sbx_root is not None and sbx_root.is_dir())
                self.assertTrue(h.port_released)
                self.assertTrue(cb.verify_port_closed("127.0.0.1", sbx_port))
                self.assertFalse(sbx_root.exists())

    def test_14_suite_self_bench_all_targets_survive_and_zero_pycache(self) -> None:
        self.assertTrue(sys.dont_write_bytecode)
        before_pyc = set(REPO_DIR.rglob("*.pyc"))
        report = cb.run_suite_self_bench(targets="all", total_requests=24, concurrency=6)
        self.assertEqual(report["summary"]["services_tested"], 2)
        self.assertTrue(report["summary"]["all_services_survived"])
        self.assertTrue(report["summary"]["all_ports_released"])
        self.assertEqual(report["summary"]["residual_listening_ports"], [])
        after_pyc = set(REPO_DIR.rglob("*.pyc"))
        self.assertEqual(after_pyc - before_pyc, set())

    # ------------------------------------------------------------------
    # 15-16. Deep Slate-Blue HTML Hygiene, Inline SVG, XSS & Redaction
    # ------------------------------------------------------------------

    def test_15_html_report_slate_blue_hygiene_svg_rulers_no_black_no_cdn(self) -> None:
        report = cb.run_suite_self_bench(targets="reference", total_requests=32, concurrency=8)
        html_doc = cb.render_html_report(report)

        self.assertIn("#0f172a", html_doc)
        self.assertIn("#162033", html_doc)
        self.assertIn("<svg", html_doc)
        self.assertIn("P50 ", html_doc)
        self.assertIn("P95 ", html_doc)
        self.assertIn("P99 ", html_doc)
        for vid in (
            "01_oversized_request_line",
            "04_oversized_clen_no_body",
            "06_cors_dns_rebinding",
            "08_post_chaos_health_probe",
        ):
            self.assertIn(vid, html_doc)

        pure_black_re = re.compile(
            r"#000(?:000)?\b|rgba?\(\s*0\s*,\s*0\s*,\s*0\b", re.IGNORECASE
        )
        ext_url_re = re.compile(r"https?://(?!www\.w3\.org/2000/svg\b)", re.IGNORECASE)

        self.assertIsNone(pure_black_re.search(html_doc), "Pure black color detected in HTML!")
        self.assertNotIn("setInterval", html_doc)
        self.assertIsNone(ext_url_re.search(html_doc), "External URL/CDN detected in HTML!")

    def test_16_xss_escaping_and_secret_path_redaction(self) -> None:
        sk_leak = "sk-" + "LiveSecretKey1234567890"
        gh_leak = "ghp_" + "GitHubToken1234567890abc"
        gcp_leak = "AIza" + "SyFakeGoogleCloudApiKey123456"
        hex_leak = "deadbeef" * 5
        user_path = r"C:\Users\alice\Documents\private_vault.sqlite"
        xss_tag = '<script>alert("xss")</script><img src=x onerror=alert(9)>'

        poisoned_report = {
            "schema_version": "chaos-bench.v1",
            "tool_version": f"1.0.0-{xss_tag}",
            "generated_at_utc": "2026-12-29T10:00:00Z",
            "elapsed_sec": 1.2,
            "config": {"min_sandbox_port": 20000, "protected_ports_count": 46},
            "summary": {
                "chaos_vectors_passed": 8,
                "chaos_vectors_total": 8,
                "chaos_survival_rate_pct": 100.0,
                "all_services_survived": True,
                "all_post_chaos_health_200": True,
                "residual_listening_ports": [],
                "all_ports_released": True,
                "zero_thread_leaks": True,
                "peak_qps": 999.0,
                "lowest_p99_ms": 1.23,
            },
            "services": [
                {
                    "key": "poison",
                    "service_name": f"Svc {xss_tag}",
                    "description": f"Path={user_path} Keys={sk_leak} {gh_leak} {gcp_leak} Bearer myBearer999 X-UI-Token: {hex_leak}",
                    "sandbox_port": 29999,
                    "port_released": True,
                    "bench_endpoint": 'GET /api/test?q="onload="evil()',
                    "load_test": {
                        "total_requests": 10,
                        "concurrency": 2,
                        "success_2xx": 10,
                        "error_count": 0,
                        "timeout_count": 0,
                        "connections_opened": 2,
                        "requests_reused": 8,
                        "qps": 500.0,
                        "min_ms": 0.5,
                        "p50_ms": 0.9,
                        "p90_ms": 1.1,
                        "p95_ms": 1.2,
                        "p99_ms": 1.4,
                        "p99_9_ms": 1.5,
                        "max_ms": 1.6,
                        "status_codes": {"200": 10},
                        "resource_delta": {},
                        "histogram": cb.build_latency_histogram([0.5, 0.9, 1.2, 1.6]),
                    },
                    "chaos_fuzz": {
                        "post_chaos_health": 200,
                        "vectors": [
                            {
                                "id": "01_oversized_request_line",
                                "title": f"Vec {xss_tag}",
                                "passed": True,
                                "observed_status": 414,
                                "elapsed_ms": 1.0,
                                "detail": f"DB at {user_path} token={sk_leak}",
                            }
                        ],
                    },
                    "server_error_telemetry": {},
                }
            ],
        }

        redacted_json = json.dumps(cb.redact_obj(poisoned_report), ensure_ascii=False)
        html_out = cb.render_html_report(poisoned_report)

        self.assertNotIn("<script>alert", html_out)
        self.assertNotIn("<img src=x", html_out)
        self.assertIn("&lt;script&gt;alert", html_out)

        for secret in (sk_leak, gh_leak, gcp_leak, hex_leak, "myBearer999", "alice"):
            self.assertNotIn(secret, redacted_json)
            self.assertNotIn(secret, html_out)

    # ------------------------------------------------------------------
    # 17-18. CLI Exit Codes & End-to-End Artifact Output
    # ------------------------------------------------------------------

    def test_17_cli_exit_code_2_on_live_port_and_external_host(self) -> None:
        script = str(REPO_DIR / "chaos_bench.py")
        lan_ip = _join_ip(192, 168, 1, 20)
        cases = [
            ["load-test", "--url", "http://127.0.0.1:8799/state"],
            ["chaos-fuzz", "--host", "127.0.0.1", "--port", "18080"],
            ["check-target", "--url", f"http://{lan_ip}:25000/health"],
        ]
        for cli_args in cases:
            with self.subTest(args=cli_args):
                proc = subprocess.run(
                    [sys.executable, "-B", script, *cli_args],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                self.assertEqual(proc.returncode, cb.EXIT_SAFETY_GATE, proc.stderr)
                self.assertIn("SafetyGateError", proc.stderr)

    def test_18_cli_suite_self_bench_writes_valid_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)
            html_file = out_dir / "out.html"
            json_file = out_dir / "out.json"
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = cb.main(
                    [
                        "suite-self-bench",
                        "--targets",
                        "reference",
                        "--requests",
                        "24",
                        "--concurrency",
                        "6",
                        "--html-out",
                        str(html_file),
                        "--json-out",
                        str(json_file),
                    ]
                )
            self.assertEqual(rc, cb.EXIT_OK, buf_err.getvalue())
            self.assertTrue(html_file.is_file())
            self.assertTrue(json_file.is_file())
            parsed = json.loads(json_file.read_text(encoding="utf-8"))
            self.assertTrue(parsed["summary"]["all_services_survived"])
            self.assertTrue(parsed["summary"]["all_ports_released"])
            self.assertIn("<svg", html_file.read_text(encoding="utf-8"))

    # ------------------------------------------------------------------
    # 19-21. Adversarial Red-Team Fence Bypass, IPv6 Split & Symlink Tests
    # ------------------------------------------------------------------

    def test_19_safety_gate_blocks_ipv6_mapped_numeric_ips_trailing_dot_and_ctrl_chars(self) -> None:
        lan_ip = _join_ip(192, 168, 1, 20)
        bypass_matrix = [
            "http://[::1]:8188/health",
            "http://[::1]:25000/health",
            "::1:8188",
            "http://[0:0:0:0:0:0:0:1]:8799/state",
            "http://[0:0:0:0:0:0:0:1]:25000/state",
            "http://[::ffff:127.0.0.1]:8188/",
            "http://[::ffff:127.0.0.1]:25000/",
            "http://[::]:25000/",
            "http://LOCALHOST:8188/",
            "http://LOCALHOST:8799/",
            "http://LOCALHOST:9090/",
            "http://LOCALHOST:18080/",
            "http://LOCALHOST:18088/",
            "http://LOCALHOST:8801/",
            "http://LOCALHOST:8806/",
            "http://localhost.:25000/health",
            "http://localhost.:8188/health",
            "http://127.0.0.2:25000/health",
            "http://127.0.0.2:8188/health",
            "http://127.255.255.254:25000/health",
            "http://0.0.0.0:25000/health",
            "http://2130706433:25000/health",
            "http://2130706433:8188/health",
            "http://0x7f000001:25000/health",
            "http://0177.0.0.1:25000/health",
            f"http://{lan_ip}:8188/health",
            "http://workstation.local:25000/health",
            "http://127.0.0.1:25000/health\tHTTP/1.1",
            "http://127.0.0.1:25000/health\x07bell",
            "http://127.0.0.1:25000/health\x1fctrl",
            ("::1", 25000),
            ("::ffff:127.0.0.1", 25000),
            ("127.0.0.2", 25000),
            ("localhost.", 25000),
            ("2130706433", 25000),
        ]
        for target in bypass_matrix:
            with self.subTest(target=target):
                with self.assertRaises(cb.SafetyGateError):
                    cb.assert_safe_sandbox_target(target)

        with mock.patch("socket.socket", side_effect=AssertionError("Must not dial!")), mock.patch(
            "http.client.HTTPConnection", side_effect=AssertionError("Must not dial!")
        ):
            with self.assertRaises(cb.SafetyGateError):
                cb.run_chaos_fuzz("127.0.0.1", 25000, sandbox_port=25000, health_path="/health\r\nX-Evil: 1")
            with self.assertRaises(cb.SafetyGateError):
                cb.run_chaos_fuzz("127.0.0.1", 25000, sandbox_port=25000, auth_header_name="Bad Header\r\n")
            with self.assertRaises(cb.SafetyGateError):
                cb.run_load_test("http://127.0.0.1:25000/ok", sandbox_port=25000, headers={"X-Inj": "a\r\nb: 1"})
            with self.assertRaises(cb.SafetyGateError):
                cb.run_load_test("http://127.0.0.1:25000/ok", sandbox_port=25000, headers={"Host": "evil.example"})

    def test_20_localhost_ipv4_pinning_prevents_ipv6_split_and_3xx_redirects_never_followed(self) -> None:
        port = cb.allocate_sandbox_port()
        redir_trap_port = cb.allocate_sandbox_port()
        while redir_trap_port == port:
            redir_trap_port = cb.allocate_sandbox_port()

        v4_hits = 0
        v6_hits = 0
        trap_hits = 0

        class _V4Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args):  # noqa: A002
                return

            def do_GET(self) -> None:
                nonlocal v4_hits
                v4_hits += 1
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{redir_trap_port}/pwn")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/redir-live":
                    self.send_response(307)
                    self.send_header("Location", "http://127.0.0.1:8188/prompt")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"v4")

        class _V6TrapHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args):  # noqa: A002
                return

            def do_GET(self) -> None:
                nonlocal v6_hits
                v6_hits += 1
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"v6")

        class _TrapHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args):  # noqa: A002
                return

            def do_GET(self) -> None:
                nonlocal trap_hits
                trap_hits += 1
                self.send_response(200)
                self.send_header("Content-Length", "4")
                self.end_headers()
                self.wfile.write(b"trap")

        class _V6Server(_CustomTestServer):
            address_family = socket.AF_INET6

        srv_v4 = _CustomTestServer(("127.0.0.1", port), _V4Handler)
        th_v4 = threading.Thread(target=srv_v4.serve_forever, daemon=True)
        th_v4.start()

        srv_trap = _CustomTestServer(("127.0.0.1", redir_trap_port), _TrapHandler)
        th_trap = threading.Thread(target=srv_trap.serve_forever, daemon=True)
        th_trap.start()

        srv_v6 = None
        th_v6 = None
        try:
            try:
                srv_v6 = _V6Server(("::1", port), _V6TrapHandler)
                th_v6 = threading.Thread(target=srv_v6.serve_forever, daemon=True)
                th_v6.start()
            except OSError:
                srv_v6 = None

            res_lh = cb.run_load_test(
                f"http://localhost:{port}/ok",
                sandbox_port=port,
                total_requests=6,
                concurrency=2,
                warmup_requests=1,
            )
            self.assertEqual(res_lh["success_2xx"], 6)
            self.assertEqual(v6_hits, 0)
            self.assertGreaterEqual(v4_hits, 6)

            for rpath, code_str in (("/redir", "302"), ("/redir-live", "307")):
                res_rd = cb.run_load_test(
                    f"http://127.0.0.1:{port}{rpath}",
                    sandbox_port=port,
                    total_requests=4,
                    concurrency=2,
                    warmup_requests=0,
                )
                self.assertEqual(res_rd["status_codes"].get(code_str), 4)
                self.assertEqual(trap_hits, 0)
        finally:
            if srv_v6 is not None and th_v6 is not None:
                srv_v6.shutdown()
                th_v6.join(timeout=3)
                srv_v6.server_close()
            srv_trap.shutdown()
            th_trap.join(timeout=3)
            srv_trap.server_close()
            srv_v4.shutdown()
            th_v4.join(timeout=3)
            srv_v4.server_close()

    def test_21_output_file_blocks_reparse_junction_protected_ext_and_scrubs_surrogates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for ext in (".py", ".db", ".sqlite", ".exe"):
                with self.assertRaises(ValueError):
                    cb._write_output_file(str(root / f"danger{ext}"), "{}")

            clean_out = cb._write_output_file(str(root / "surr.json"), f"ok-{chr(0xD800)}-done")
            self.assertIn(chr(0xFFFD), clean_out.read_text(encoding="utf-8"))

            if os.name == "nt":
                real_dir = root / "real_victim"
                real_dir.mkdir()
                victim_file = real_dir / "report.html"
                victim_file.write_text("KEEP", encoding="utf-8")
                junc_dir = root / "junc_out"
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(junc_dir), str(real_dir)],
                    check=True,
                    capture_output=True,
                )
                try:
                    with self.assertRaises(ValueError):
                        cb._write_output_file(str(junc_dir / "report.html"), "OVERWRITE")
                    self.assertEqual(victim_file.read_text(encoding="utf-8"), "KEEP")
                finally:
                    os.rmdir(junc_dir)
            else:
                real_dir = root / "real_victim"
                real_dir.mkdir()
                victim_file = real_dir / "report.html"
                victim_file.write_text("KEEP", encoding="utf-8")
                sym_dir = root / "sym_out"
                os.symlink(real_dir, sym_dir)
                try:
                    with self.assertRaises(ValueError):
                        cb._write_output_file(str(sym_dir / "report.html"), "OVERWRITE")
                    self.assertEqual(victim_file.read_text(encoding="utf-8"), "KEEP")
                finally:
                    os.unlink(sym_dir)

    # ------------------------------------------------------------------
    # 22-23. Configurable Extra Protected Port Fence & CLI --version
    # ------------------------------------------------------------------

    def test_22_configurable_extra_protected_ports_api_env_and_cli(self) -> None:
        # API extra_protected_ports blocks custom port even with matching sandbox_port
        with self.assertRaises(cb.SafetyGateError):
            cb.assert_safe_sandbox_target(
                "http://127.0.0.1:26123/health",
                sandbox_port=26123,
                extra_protected_ports=[26123],
            )
        # Environment variable CHAOS_BENCH_PROTECTED_PORTS appends to fence
        with mock.patch.dict(os.environ, {"CHAOS_BENCH_PROTECTED_PORTS": "26456,26457"}):
            with self.assertRaises(cb.SafetyGateError):
                cb.assert_safe_sandbox_target("http://127.0.0.1:26456/health")
            self.assertEqual(
                cb.assert_safe_sandbox_target("http://127.0.0.1:26458/health")[1],
                26458,
            )
        # CLI --extra-protected-ports exits with EXIT_SAFETY_GATE (2)
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc = cb.main(
                [
                    "check-target",
                    "--url",
                    "http://127.0.0.1:27777/health",
                    "--extra-protected-ports",
                    "27777,27778",
                ]
            )
        self.assertEqual(rc, cb.EXIT_SAFETY_GATE)
        self.assertIn("SafetyGateError", buf_err.getvalue())

    def test_23_cli_version_flag_and_short_path_output(self) -> None:
        script = str(REPO_DIR / "chaos_bench.py")
        proc = subprocess.run(
            [sys.executable, "-B", script, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(cb.__version__, proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
