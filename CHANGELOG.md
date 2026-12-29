# Changelog

All notable changes to **ChaosBench** are documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Pure Python 3.12 standard-library (`dependencies = []`, `sys.dont_write_bytecode = True`) loopback HTTP P99 load-benchmarking and raw-socket chaos fuzzing engine (`chaos_bench.py`).
- Non-removable default protected port safety fence (`PROTECTED_LIVE_PORTS`) with additive configuration via `--extra-protected-ports`, `CHAOS_BENCH_PROTECTED_PORTS`, and `extra_protected_ports`, guaranteeing **0 bytes sent** (`SafetyGateError`, exit code `2`) on any unauthorized or non-loopback target.
- Multi-threaded HTTP/1.1 Keep-Alive connection-pooled load benchmarker (`load-test`) with exact R-7 interpolated P50/P90/P95/P99/P99.9 percentiles, tail-aware latency histograms, and cross-platform thread/handle/RSS resource delta telemetry.
- 8-vector raw TCP socket malformed-packet & protocol chaos fault-injection suite (`chaos-fuzz`): oversized >64 KB URI lines, binary garbage headers/frames, truncated mid-header FIN/RST aborts, 100 MiB stalled Content-Length deadlock probes, single/double-encoded path traversal, cross-origin CSRF & DNS rebinding Host spoofing, concurrent auth-storm fuzzing, and immediate post-chaos liveness verification.
- Built-in isolated ephemeral sandbox benchmark suite (`suite-self-bench`) covering hardened in-memory Keep-Alive and SQLite WAL REST servers with post-exit 0-residual-port verification.
- Red-team hardening: IPv4 `127.0.0.1` dial pinning (blocking IPv6 `[::1]` split), CRLF/control-character & spoofed Host header rejection, protected output extension & symlink/NTFS reparse-point guards, unpaired UTF-16 surrogate scrubbing, and XSS-safe deep slate-blue (`#0f172a` / `#162033`) offline inline-SVG HTML reports.
- `__version__ = "1.0.0"`, `--version`, UTF-8 stdout/stderr reconfiguration, `os.path.realpath` short-path compatibility, and cross-platform GitHub Actions CI (`ubuntu-latest` + `windows-latest`).
