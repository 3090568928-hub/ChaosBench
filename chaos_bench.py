#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ChaosBench — Sandbox-Only Loopback HTTP P99 Load & Malformed-Packet Chaos Tester.

Pure Python 3.12 standard library (0 external dependencies, zero bytecode generation).
Strictly targets ephemeral IPv4 loopback (127.0.0.1 / localhost) sandbox instances ONLY.
Hard-blocks all default protected ports (PROTECTED_LIVE_PORTS), configurable extra
protected ports, and non-loopback addresses via SafetyGateError (exit code 2) before
a single byte is ever transmitted.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import ctypes
import gc
import hmac
import html
import http.client
import http.server
import itertools
import json
import math
import os
import random
import re
import secrets
import socket
import socketserver
import sqlite3
import stat
import statistics
import struct
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

__version__ = "1.0.0"

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_SAFETY_GATE = 2

MIN_SANDBOX_PORT = 20000
MAX_SANDBOX_PORT = 60000

TOOL_DIR = Path(os.path.realpath(__file__)).parent
DEFAULT_STATE_DIR = TOOL_DIR / "state"

# ---------------------------------------------------------------------------
# 1. Hard Safety Gate (Zero-Byte Guarantee for Live & External Targets)
# ---------------------------------------------------------------------------

# Default non-removable hard-block fence covering common local microservices,
# proxy/admin control ports, AI inference runtimes, and privileged/system ports.
# Additional ports can be appended via CHAOS_BENCH_PROTECTED_PORTS or
# --extra-protected-ports / extra_protected_ports (strictly additive).
PROTECTED_LIVE_PORTS: frozenset[int] = frozenset(
    {
        # Common local HTTP service, bridge, dashboard & proxy ports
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
        # Privileged, remote admin, RPC, proxy & inference runtime ports
        22,
        80,
        135,
        139,
        443,
        445,
        3389,
        5040,
        5283,
        5357,
        5985,
        5986,
        6768,
        6799,
        6800,
        7680,
        7890,
        7891,
        8188,
        8791,
        8794,
        8800,
        8802,
        8805,
        8806,
        8807,
        8808,
        10808,
        10809,
        13508,
        18088,
        34010,
        47001,
    }
)

ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost"})
_IPV4_LOOPBACK_DIAL_HOST = "127.0.0.1"
_HTTP_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_REPLACEMENT_CHAR = chr(0xFFFD)
_SURROGATE_RE = re.compile("[" + chr(0xD800) + "-" + chr(0xDFFF) + "]")
_FORBIDDEN_OUT_EXTS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyc",
        ".pyo",
        ".exe",
        ".dll",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".db",
        ".sqlite",
        ".sqlite3",
    }
)


class SafetyGateError(RuntimeError):
    """Raised immediately before any socket allocation when a target violates sandbox rules."""


def _configure_stdio() -> None:
    """Reconfigure stdout/stderr to UTF-8 with safe error replacement."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def parse_port_spec(spec: str | None) -> frozenset[int]:
    """Parse a comma/semicolon-separated port list (e.g. '25001,25002') into valid port ints."""
    if not spec:
        return frozenset()
    ports: set[int] = set()
    for part in re.split(r"[,;\s]+", str(spec).strip()):
        if not part:
            continue
        try:
            val = int(part)
        except ValueError as exc:
            raise SafetyGateError(f"Invalid protected port value: {part!r}") from exc
        if val < 1 or val > 65535:
            raise SafetyGateError(f"Protected port out of TCP range [1, 65535]: {val}")
        ports.add(val)
    return frozenset(ports)


def build_protected_ports(
    extra_protected_ports: Iterable[int] | None = None,
    *,
    include_env: bool = True,
) -> frozenset[int]:
    """Return the effective protected port fence (always a superset of PROTECTED_LIVE_PORTS)."""
    merged = set(PROTECTED_LIVE_PORTS)
    if include_env:
        env_raw = os.getenv("CHAOS_BENCH_PROTECTED_PORTS", "")
        if env_raw:
            merged.update(parse_port_spec(env_raw))
    if extra_protected_ports is not None:
        for raw_p in extra_protected_ports:
            try:
                p = int(raw_p)
            except (TypeError, ValueError) as exc:
                raise SafetyGateError(f"Invalid extra protected port: {raw_p!r}") from exc
            if p < 1 or p > 65535:
                raise SafetyGateError(f"Extra protected port out of TCP range [1, 65535]: {p}")
            merged.add(p)
    return frozenset(merged)


def assert_safe_sandbox_target(
    target: str | tuple[str, int],
    port: int | None = None,
    *,
    sandbox_port: int | None = None,
    extra_protected_ports: Iterable[int] | None = None,
) -> tuple[str, int, str]:
    """Validate that a target points strictly to an authorized loopback sandbox port.

    Rules enforced (0 bytes sent on failure):
    1. Host MUST be exact ``127.0.0.1`` or ``localhost`` (no LAN IPs, no 0.0.0.0, no ::1,
       no external domains, no userinfo@host tricks, no non-http schemes).
    2. Port MUST be explicitly specified in ``[1024, 65535]``.
    3. Port MUST NEVER belong to ``PROTECTED_LIVE_PORTS`` or any configured extra
       protected ports (unconditional, non-overridable).
    4. Port MUST be ``>= 20000`` unless an explicit ``sandbox_port`` (``>= 1024`` and not
       in the protected port fence) is supplied and matches ``port`` 1:1.

    Returns ``(normalized_host, validated_port, request_path)``.
    """
    effective_protected = build_protected_ports(extra_protected_ports)
    raw_host = ""
    raw_port: int | None = port
    req_path = "/"

    if isinstance(target, tuple):
        if len(target) != 2:
            raise SafetyGateError("Target tuple must be (host, port)")
        raw_host = str(target[0] or "").strip()
        try:
            raw_port = int(target[1])
        except (TypeError, ValueError) as exc:
            raise SafetyGateError(f"Invalid port in target tuple: {target[1]!r}") from exc
    elif isinstance(target, str):
        text = target.strip()
        if not text:
            raise SafetyGateError("Empty target is forbidden")
        if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text):
            raise SafetyGateError("Control characters or whitespace in target are forbidden")

        if "://" in text:
            parsed = urllib.parse.urlsplit(text)
            if parsed.scheme.lower() != "http":
                raise SafetyGateError(
                    f"Only plain loopback http:// scheme is permitted (got {parsed.scheme!r})"
                )
            if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
                raise SafetyGateError("Embedded URL credentials / @-netloc redirection forbidden")
            raw_host = (parsed.hostname or "").strip()
            try:
                url_port = parsed.port
            except ValueError as exc:
                raise SafetyGateError(f"Malformed URL port in {text!r}") from exc
            if url_port is not None:
                if raw_port is not None and int(raw_port) != int(url_port):
                    raise SafetyGateError(
                        f"Conflicting URL port ({url_port}) and explicit port ({raw_port})"
                    )
                raw_port = int(url_port)
            req_path = parsed.path or "/"
            if parsed.query:
                req_path = f"{req_path}?{parsed.query}"
        else:
            if "@" in text or "/" in text:
                raise SafetyGateError(
                    "Bare host target must not contain '@' or '/'; pass a full http://127.0.0.1:<port>/path URL"
                )
            if ":" in text:
                if text.startswith("[") or text.count(":") > 1:
                    raise SafetyGateError(f"IPv6 or multi-colon host forbidden: {text!r}")
                h_part, p_part = text.rsplit(":", 1)
                raw_host = h_part.strip()
                try:
                    parsed_p = int(p_part)
                except ValueError as exc:
                    raise SafetyGateError(f"Invalid port in {text!r}") from exc
                if raw_port is not None and int(raw_port) != parsed_p:
                    raise SafetyGateError(
                        f"Conflicting host:port ({parsed_p}) and explicit port ({raw_port})"
                    )
                raw_port = parsed_p
            else:
                raw_host = text
    else:
        raise SafetyGateError(f"Unsupported target type: {type(target).__name__}")

    norm_host = raw_host.lower()
    if norm_host not in ALLOWED_LOOPBACK_HOSTS:
        raise SafetyGateError(
            f"Host {raw_host!r} rejected: strictly '127.0.0.1' or 'localhost' allowed"
        )

    if raw_port is None:
        raise SafetyGateError("Explicit sandbox port is required (implicit default port forbidden)")
    try:
        validated_port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise SafetyGateError(f"Invalid port value: {raw_port!r}") from exc

    if validated_port < 1024 or validated_port > 65535:
        raise SafetyGateError(
            f"Port {validated_port} rejected: privileged (<1024) or out-of-range (>65535)"
        )

    if validated_port in effective_protected:
        raise SafetyGateError(
            f"Port {validated_port} is a PROTECTED PORT — chaos/load testing strictly forbidden"
        )

    if sandbox_port is not None:
        try:
            sbx_p = int(sandbox_port)
        except (TypeError, ValueError) as exc:
            raise SafetyGateError(f"Invalid sandbox_port: {sandbox_port!r}") from exc
        if sbx_p in effective_protected or sbx_p < 1024 or sbx_p > 65535:
            raise SafetyGateError(
                f"Declared sandbox_port {sbx_p} is protected or out of valid user range"
            )
        if validated_port != sbx_p:
            raise SafetyGateError(
                f"Target port {validated_port} does not match authorized sandbox_port {sbx_p}"
            )
    else:
        if validated_port < MIN_SANDBOX_PORT:
            raise SafetyGateError(
                f"Port {validated_port} < {MIN_SANDBOX_PORT} rejected without explicit sandbox_port lock"
            )

    return norm_host, validated_port, req_path


def allocate_sandbox_port(
    min_port: int = MIN_SANDBOX_PORT,
    max_port: int = MAX_SANDBOX_PORT,
    max_attempts: int = 128,
    *,
    extra_protected_ports: Iterable[int] | None = None,
) -> int:
    """Pick an unbound ephemeral loopback port in [min_port, max_port] outside protected ports."""
    lo = max(MIN_SANDBOX_PORT, int(min_port))
    hi = min(65535, int(max_port))
    if lo >= hi:
        raise ValueError(f"Invalid port range [{lo}, {hi}]")

    protected = build_protected_ports(extra_protected_ports)
    rng = random.SystemRandom()
    for _ in range(max_attempts):
        cand = rng.randint(lo, hi)
        if cand in protected:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                try:
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                except OSError:
                    pass
            try:
                probe.bind(("127.0.0.1", cand))
                return cand
            except OSError:
                continue
    raise RuntimeError(f"Unable to allocate free sandbox port in [{lo}, {hi}]")


def is_port_listening(host: str, port: int, timeout: float = 0.22) -> bool:
    """Return True if a TCP listener accepts connections on (host, port)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, int(port))) == 0


def verify_port_closed(host: str, port: int, timeout: float = 0.22, retries: int = 4) -> bool:
    """Confirm 0 residual TCP listener remains on (host, port) after sandbox shutdown."""
    for attempt in range(max(1, retries)):
        if not is_port_listening(host, port, timeout=timeout):
            return True
        if attempt + 1 < retries:
            time.sleep(0.05)
    return False


# ---------------------------------------------------------------------------
# 2. Redaction & Sanitization (Secrets, Tokens, User/Temp Paths)
# ---------------------------------------------------------------------------

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)\b(X-UI-Token|X-API-Token|X-Admin-Token|X-Sandbox-Token|Authorization|api[_-]?key|token|secret)\s*([:=])\s*(Bearer\s+)?([^\s\"'&,;}{]+)"
        ),
        r"\1\2[REDACTED_TOKEN]",
    ),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b", re.IGNORECASE), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), "[REDACTED_SK_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{12,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{16,}\b"), "[REDACTED_GCP_KEY]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    # Redact Windows/POSIX user home & Temp sandbox paths
    (
        re.compile(r"(?i)[A-Z]:\\Users\\[^\\\s\"'<>|]+\\AppData\\Local\\Temp\\[^\s\"'<>|]*"),
        r"[TEMP_SANDBOX]",
    ),
    (re.compile(r"(?i)[A-Z]:\\Users\\[^\\\s\"'<>|]+"), r"[USER_HOME]"),
    (re.compile(r"/(?:Users|home)/[^/\s\"'<>|]+"), r"[USER_HOME]"),
    (re.compile(r"/tmp/chaos_bench_sbx_[^\s\"'<>|]*"), r"[TEMP_SANDBOX]"),
)

_RAW_HEX_SECRET_RE = re.compile(r"\b[0-9a-fA-F]{28,64}\b")


def redact_text(value: str, *, preserve_sha256: bool = False) -> str:
    """Strip API keys, auth headers, tokens, emails, and local user/temp paths."""
    if not value:
        return ""
    out = str(value)
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    if not preserve_sha256:
        out = _RAW_HEX_SECRET_RE.sub("[REDACTED_HEX]", out)
    return out


def redact_obj(obj: Any, *, _key: str = "") -> Any:
    """Recursively redact sensitive strings inside dicts/lists prior to persistence."""
    preserve_hash = _key.lower().endswith("sha256")
    if isinstance(obj, str):
        return redact_text(obj, preserve_sha256=preserve_hash)
    if isinstance(obj, Mapping):
        return {str(k): redact_obj(v, _key=str(k)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_obj(item, _key=_key) for item in obj]
    if isinstance(obj, tuple):
        return [redact_obj(item, _key=_key) for item in obj]
    return obj


# ---------------------------------------------------------------------------
# 3. Pure-Stdlib Cross-Platform Process Telemetry & Exact Percentile Math
# ---------------------------------------------------------------------------


if os.name == "nt":
    from ctypes import wintypes as _wintypes

    class _PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
        _fields_ = [
            ("cb", _wintypes.DWORD),
            ("PageFaultCount", _wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
            ("PrivateUsage", ctypes.c_size_t),
        ]


def _win32_handles_and_memory() -> tuple[int, int, int]:
    """Return (os_handle_or_fd_count, rss_bytes, private_bytes) via Win32 or POSIX /proc."""
    if os.name == "nt":
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetCurrentProcess.argtypes = []
            k32.GetCurrentProcess.restype = _wintypes.HANDLE
            proc = k32.GetCurrentProcess()

            k32.GetProcessHandleCount.argtypes = [_wintypes.HANDLE, ctypes.POINTER(_wintypes.DWORD)]
            k32.GetProcessHandleCount.restype = _wintypes.BOOL
            h_cnt = _wintypes.DWORD(0)
            ok_h = bool(k32.GetProcessHandleCount(proc, ctypes.byref(h_cnt)))

            k32.K32GetProcessMemoryInfo.argtypes = [
                _wintypes.HANDLE,
                ctypes.POINTER(_PROCESS_MEMORY_COUNTERS_EX),
                _wintypes.DWORD,
            ]
            k32.K32GetProcessMemoryInfo.restype = _wintypes.BOOL
            pmc = _PROCESS_MEMORY_COUNTERS_EX()
            pmc.cb = ctypes.sizeof(_PROCESS_MEMORY_COUNTERS_EX)
            ok_m = bool(k32.K32GetProcessMemoryInfo(proc, ctypes.byref(pmc), pmc.cb))

            handles = int(h_cnt.value) if ok_h else 0
            rss = int(pmc.WorkingSetSize) if ok_m else 0
            priv = int(pmc.PrivateUsage) if ok_m else 0
            return handles, rss, priv
        except Exception:
            return 0, 0, 0

    # Linux / POSIX lightweight stdlib telemetry via /proc/self
    fd_count = 0
    rss_bytes = 0
    priv_bytes = 0
    try:
        if os.path.isdir("/proc/self/fd"):
            fd_count = len(os.listdir("/proc/self/fd"))
    except OSError:
        fd_count = 0
    try:
        if os.path.isfile("/proc/self/status"):
            with open("/proc/self/status", "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            rss_bytes = int(parts[1]) * 1024
                    elif line.startswith("VmData:"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1].isdigit():
                            priv_bytes = int(parts[1]) * 1024
    except OSError:
        pass
    return fd_count, rss_bytes, priv_bytes


def snapshot_process_resources() -> dict[str, Any]:
    """Capture active Python thread count, OS handle/FD count, and RSS/Private memory."""
    handles, rss_bytes, priv_bytes = _win32_handles_and_memory()
    return {
        "active_threads": threading.active_count(),
        "os_handles": handles,
        "rss_bytes": rss_bytes,
        "private_bytes": priv_bytes,
        "rss_mb": round(rss_bytes / 1048576.0, 3),
        "private_mb": round(priv_bytes / 1048576.0, 3),
    }


def compute_resource_delta(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    thread_leak_threshold: int = 2,
    handle_leak_threshold: int = 40,
) -> dict[str, Any]:
    """Compute post-load thread, handle, and memory deltas for leak detection."""
    t_before = int(before.get("active_threads", 0))
    t_after = int(after.get("active_threads", 0))
    h_before = int(before.get("os_handles", 0))
    h_after = int(after.get("os_handles", 0))
    rss_before = int(before.get("rss_bytes", 0))
    rss_after = int(after.get("rss_bytes", 0))
    priv_before = int(before.get("private_bytes", 0))
    priv_after = int(after.get("private_bytes", 0))

    t_delta = t_after - t_before
    h_delta = h_after - h_before
    rss_delta_mb = round((rss_after - rss_before) / 1048576.0, 3)
    priv_delta_mb = round((priv_after - priv_before) / 1048576.0, 3)

    return {
        "threads_before": t_before,
        "threads_after": t_after,
        "thread_delta": t_delta,
        "handles_before": h_before,
        "handles_after": h_after,
        "handle_delta": h_delta,
        "rss_mb_before": round(rss_before / 1048576.0, 3),
        "rss_mb_after": round(rss_after / 1048576.0, 3),
        "rss_delta_mb": rss_delta_mb,
        "private_delta_mb": priv_delta_mb,
        "thread_leak_suspected": t_delta > max(1, int(thread_leak_threshold)),
        "handle_leak_suspected": h_before > 0 and h_delta > max(8, int(handle_leak_threshold)),
    }


def compute_percentile(sorted_samples: Sequence[float], pct: float) -> float:
    """Compute exact continuous linear-interpolated percentile (R-7 / NumPy standard).

    Requires ``sorted_samples`` sorted in ascending order and ``0.0 <= pct <= 100.0``.
    """
    if math.isnan(pct) or pct < 0.0 or pct > 100.0:
        raise ValueError(f"Percentile must be within [0.0, 100.0], got {pct!r}")
    n = len(sorted_samples)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_samples[0])
    if pct <= 0.0:
        return float(sorted_samples[0])
    if pct >= 100.0:
        return float(sorted_samples[-1])

    pos = (pct / 100.0) * (n - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_samples[lo])
    frac = pos - lo
    return float(sorted_samples[lo]) + frac * (float(sorted_samples[hi]) - float(sorted_samples[lo]))


def compute_latency_stats(samples_ms: Sequence[float]) -> dict[str, float]:
    """Compute complete tail-latency statistics (min, mean, stdev, p50..p99.9, max) in ms."""
    if not samples_ms:
        return {
            "count": 0,
            "min": 0.0,
            "mean": 0.0,
            "stdev": 0.0,
            "p50": 0.0,
            "p90": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "p99_9": 0.0,
            "max": 0.0,
        }
    ordered = sorted(float(x) for x in samples_ms)
    mean_v = sum(ordered) / len(ordered)
    stdev_v = statistics.pstdev(ordered) if len(ordered) > 1 else 0.0
    return {
        "count": len(ordered),
        "min": round(ordered[0], 4),
        "mean": round(mean_v, 4),
        "stdev": round(stdev_v, 4),
        "p50": round(compute_percentile(ordered, 50.0), 4),
        "p90": round(compute_percentile(ordered, 90.0), 4),
        "p95": round(compute_percentile(ordered, 95.0), 4),
        "p99": round(compute_percentile(ordered, 99.0), 4),
        "p99_9": round(compute_percentile(ordered, 99.9), 4),
        "max": round(ordered[-1], 4),
    }


def build_latency_histogram(samples_ms: Sequence[float], bins: int = 16) -> dict[str, Any]:
    """Build a tail-aware latency histogram so P50 / P95 / P99 rulers render proportionally."""
    num_bins = max(4, int(bins))
    if not samples_ms:
        return {
            "bins": num_bins,
            "domain_min_ms": 0.0,
            "domain_max_ms": 1.0,
            "overflow_count": 0,
            "buckets": [
                {"index": i, "low_ms": 0.0, "high_ms": 0.0, "count": 0, "is_overflow": False}
                for i in range(num_bins)
            ],
        }

    ordered = sorted(float(x) for x in samples_ms)
    lo = max(0.0, ordered[0] * 0.92)
    p99 = compute_percentile(ordered, 99.0)
    p99_9 = compute_percentile(ordered, 99.9)
    raw_max = ordered[-1]

    # Prevent a single extreme GC spike from squashing 99% of samples into bin 0
    upper_ref = p99_9 if len(ordered) >= 1000 else p99 * 1.45
    tail_cap = max(upper_ref * 1.08, p99 * 1.35, lo + 0.08)
    has_overflow = raw_max > tail_cap * 1.15
    hi = tail_cap if has_overflow else max(raw_max * 1.02, lo + 0.08)
    span = max(hi - lo, 1e-6)
    step = span / num_bins

    counts = [0] * num_bins
    overflow_cnt = 0
    for val in ordered:
        if val >= hi:
            counts[num_bins - 1] += 1
            if has_overflow and val > hi:
                overflow_cnt += 1
        else:
            idx = int((val - lo) / step)
            idx = max(0, min(num_bins - 1, idx))
            counts[idx] += 1

    buckets = []
    for i in range(num_bins):
        b_lo = lo + i * step
        b_hi = lo + (i + 1) * step
        buckets.append(
            {
                "index": i,
                "low_ms": round(b_lo, 4),
                "high_ms": round(b_hi, 4),
                "count": counts[i],
                "is_overflow": bool(has_overflow and i == num_bins - 1 and overflow_cnt > 0),
            }
        )

    return {
        "bins": num_bins,
        "domain_min_ms": round(lo, 4),
        "domain_max_ms": round(hi, 4),
        "raw_max_ms": round(raw_max, 4),
        "overflow_count": overflow_cnt,
        "buckets": buckets,
    }


# ---------------------------------------------------------------------------
# 4. High-Concurrency Tail-Latency Micro-Benchmark Engine (load-test)
# ---------------------------------------------------------------------------


def _validate_http_request_path(label: str, path_value: str) -> str:
    """Ensure raw HTTP request-target paths contain no whitespace or ASCII control characters."""
    s = str(path_value or "")
    if not s.startswith("/") or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in s):
        raise SafetyGateError(
            f"Invalid {label} {path_value!r}: must start with '/' and contain no control/whitespace chars"
        )
    return s


def _validate_http_header_pair(name: str, value: str) -> tuple[str, str]:
    """Reject header CRLF/NUL injection and illegal RFC-9110 header field names."""
    k = str(name or "").strip()
    v = str(value if value is not None else "")
    if not k or not _HTTP_HEADER_NAME_RE.match(k):
        raise SafetyGateError(f"Invalid HTTP header name: {name!r}")
    if any(ch in v for ch in ("\r", "\n", "\x00")):
        raise SafetyGateError(f"Control character injection forbidden in header {k!r}")
    return k, v


def run_load_test(
    url: str,
    *,
    sandbox_port: int | None = None,
    extra_protected_ports: Iterable[int] | None = None,
    method: str = "GET",
    total_requests: int = 200,
    concurrency: int = 16,
    timeout: float = 3.0,
    headers: Mapping[str, str] | None = None,
    body: bytes | str | None = None,
    keep_alive: bool = True,
    warmup_requests: int = 4,
) -> dict[str, Any]:
    """Execute a multi-threaded HTTP connection-pooled load benchmark against a safe sandbox URL."""
    host, port, req_path = assert_safe_sandbox_target(
        url,
        sandbox_port=sandbox_port,
        extra_protected_ports=extra_protected_ports,
    )

    n_reqs = max(1, int(total_requests))
    n_workers = max(1, min(int(concurrency), n_reqs))
    req_timeout = max(0.02, float(timeout))
    http_method = str(method or "GET").upper()

    if isinstance(body, str):
        payload_bytes: bytes | None = body.encode("utf-8")
    else:
        payload_bytes = body

    base_headers: dict[str, str] = {
        "Host": f"{host}:{port}",
        "Connection": "keep-alive" if keep_alive else "close",
        "Accept": "application/json, text/plain, */*",
        "User-Agent": f"ChaosBench/{__version__}",
    }
    if payload_bytes is not None:
        base_headers["Content-Length"] = str(len(payload_bytes))
        base_headers.setdefault("Content-Type", "application/json")
    if headers:
        allowed_hosts = {
            host,
            f"{host}:{port}",
            "127.0.0.1",
            f"127.0.0.1:{port}",
            "localhost",
            f"localhost:{port}",
        }
        for hk, hv in headers.items():
            clean_k, clean_v = _validate_http_header_pair(str(hk), str(hv))
            if clean_k.lower() == "host" and clean_v.strip().lower() not in allowed_hosts:
                raise SafetyGateError(f"Spoofed Host header {clean_v!r} forbidden in load-test")
            base_headers[clean_k] = clean_v

    # Pin socket connection strictly to IPv4 127.0.0.1 so 'localhost' never splits onto an IPv6 [::1] listener
    dial_host = _IPV4_LOOPBACK_DIAL_HOST

    # Optional warm-up (untimed) to prime caches & initial accept loop
    for _ in range(max(0, int(warmup_requests))):
        w_conn = http.client.HTTPConnection(dial_host, port, timeout=req_timeout)
        try:
            w_conn.request(http_method, req_path, body=payload_bytes, headers=base_headers)
            w_resp = w_conn.getresponse()
            w_resp.read()
        except Exception:
            pass
        finally:
            w_conn.close()

    gc.collect()
    res_before = snapshot_process_resources()

    counter = itertools.count(0)
    latencies_per_worker: list[list[float]] = [[] for _ in range(n_workers)]
    statuses_per_worker: list[dict[str, int]] = [{} for _ in range(n_workers)]
    stats_per_worker: list[dict[str, int]] = [
        {
            "success_2xx": 0,
            "http_non_2xx": 0,
            "transport_errors": 0,
            "timeouts": 0,
            "connections_opened": 0,
            "requests_reused": 0,
        }
        for _ in range(n_workers)
    ]
    start_barrier = threading.Barrier(n_workers)

    def _worker(wid: int) -> None:
        w_lat = latencies_per_worker[wid]
        w_codes = statuses_per_worker[wid]
        w_st = stats_per_worker[wid]
        conn: http.client.HTTPConnection | None = None
        has_active_socket = False

        try:
            start_barrier.wait(timeout=5.0)
        except threading.BrokenBarrierError:
            return

        try:
            while True:
                idx = next(counter)
                if idx >= n_reqs:
                    break

                t0 = time.perf_counter_ns()
                try:
                    if conn is None:
                        conn = http.client.HTTPConnection(dial_host, port, timeout=req_timeout)
                        has_active_socket = False

                    try:
                        conn.request(http_method, req_path, body=payload_bytes, headers=base_headers)
                        resp = conn.getresponse()
                        _ = resp.read()
                        if has_active_socket:
                            w_st["requests_reused"] += 1
                        else:
                            w_st["connections_opened"] += 1
                            has_active_socket = True
                    except (
                        http.client.NotConnected,
                        http.client.CannotSendRequest,
                        http.client.BadStatusLine,
                        ConnectionResetError,
                        ConnectionAbortedError,
                        BrokenPipeError,
                    ):
                        # Stale pooled Keep-Alive socket closed by server; retry once cleanly
                        if not has_active_socket:
                            raise
                        conn.close()
                        conn = http.client.HTTPConnection(dial_host, port, timeout=req_timeout)
                        conn.request(http_method, req_path, body=payload_bytes, headers=base_headers)
                        resp = conn.getresponse()
                        _ = resp.read()
                        w_st["connections_opened"] += 1
                        has_active_socket = True

                    dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                    w_lat.append(dt_ms)

                    code = int(resp.status)
                    ckey = str(code)
                    w_codes[ckey] = w_codes.get(ckey, 0) + 1
                    if 200 <= code < 300:
                        w_st["success_2xx"] += 1
                    else:
                        w_st["http_non_2xx"] += 1

                    if not keep_alive or resp.will_close:
                        conn.close()
                        conn = None
                        has_active_socket = False
                except (TimeoutError, socket.timeout):
                    dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                    w_lat.append(dt_ms)
                    w_st["timeouts"] += 1
                    w_st["transport_errors"] += 1
                    w_codes["TIMEOUT"] = w_codes.get("TIMEOUT", 0) + 1
                    if conn is not None:
                        conn.close()
                        conn = None
                        has_active_socket = False
                except Exception:
                    dt_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
                    w_lat.append(dt_ms)
                    w_st["transport_errors"] += 1
                    w_codes["ERR"] = w_codes.get("ERR", 0) + 1
                    if conn is not None:
                        conn.close()
                        conn = None
                        has_active_socket = False
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    threads = [
        threading.Thread(target=_worker, args=(i,), name=f"chaos-load-{i}", daemon=True)
        for i in range(n_workers)
    ]
    wall_t0 = time.perf_counter_ns()
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    wall_elapsed_sec = max((time.perf_counter_ns() - wall_t0) / 1_000_000_000.0, 1e-6)

    # Allow transient server worker threads to finish socket teardown before snapshot
    time.sleep(0.04)
    gc.collect()
    res_after = snapshot_process_resources()
    res_delta = compute_resource_delta(
        res_before, res_after, thread_leak_threshold=max(2, n_workers // 2)
    )

    all_latencies: list[float] = []
    merged_codes: dict[str, int] = {}
    success_2xx = 0
    http_non_2xx = 0
    transport_errors = 0
    timeout_count = 0
    connections_opened = 0
    requests_reused = 0

    for i in range(n_workers):
        all_latencies.extend(latencies_per_worker[i])
        for ck, cv in statuses_per_worker[i].items():
            merged_codes[ck] = merged_codes.get(ck, 0) + cv
        success_2xx += stats_per_worker[i]["success_2xx"]
        http_non_2xx += stats_per_worker[i]["http_non_2xx"]
        transport_errors += stats_per_worker[i]["transport_errors"]
        timeout_count += stats_per_worker[i]["timeouts"]
        connections_opened += stats_per_worker[i]["connections_opened"]
        requests_reused += stats_per_worker[i]["requests_reused"]

    total_done = len(all_latencies)
    error_count = total_done - success_2xx
    lat_stats = compute_latency_stats(all_latencies)
    histogram = build_latency_histogram(all_latencies, bins=16)
    qps = round(total_done / wall_elapsed_sec, 2)

    return {
        "target": f"http://{host}:{port}{req_path}",
        "host": host,
        "port": port,
        "path": req_path,
        "method": http_method,
        "concurrency": n_workers,
        "keep_alive": keep_alive,
        "total_requests": total_done,
        "success_2xx": success_2xx,
        "error_count": error_count,
        "http_non_2xx": http_non_2xx,
        "transport_errors": transport_errors,
        "timeout_count": timeout_count,
        "connections_opened": connections_opened,
        "requests_reused": requests_reused,
        "elapsed_sec": round(wall_elapsed_sec, 4),
        "qps": qps,
        "min_ms": lat_stats["min"],
        "mean_ms": lat_stats["mean"],
        "p50_ms": lat_stats["p50"],
        "p90_ms": lat_stats["p90"],
        "p95_ms": lat_stats["p95"],
        "p99_ms": lat_stats["p99"],
        "p99_9_ms": lat_stats["p99_9"],
        "max_ms": lat_stats["max"],
        "latency_ms": lat_stats,
        "status_codes": dict(sorted(merged_codes.items())),
        "resource_delta": res_delta,
        "histogram": histogram,
    }


# ---------------------------------------------------------------------------
# 5. 8-Vector Malformed-Packet & Chaos Fault-Injection Suite (chaos-fuzz)
# ---------------------------------------------------------------------------


def _parse_raw_http_head(raw: bytes) -> tuple[int | None, dict[str, str], bytes]:
    """Parse raw HTTP response bytes into (status_code_or_None, lower_headers, body_preview)."""
    if not raw:
        return None, {}, b""
    sep = b"\r\n\r\n"
    idx = raw.find(sep)
    if idx < 0:
        sep = b"\n\n"
        idx = raw.find(sep)
    head_bytes = raw[:idx] if idx >= 0 else raw
    body_bytes = raw[idx + len(sep) :] if idx >= 0 else b""
    lines = head_bytes.decode("iso-8859-1", errors="replace").splitlines()
    if not lines:
        return None, {}, body_bytes[:512]
    first = lines[0].strip()
    m = re.match(r"^HTTP/\d+\.\d+\s+(\d{3})\b", first)
    code = int(m.group(1)) if m else None
    hdrs: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs[k.strip().lower()] = v.strip()
    return code, hdrs, body_bytes[:512]


def _raw_tcp_send_recv(
    host: str,
    port: int,
    payload: bytes,
    *,
    sandbox_port: int | None = None,
    extra_protected_ports: Iterable[int] | None = None,
    timeout: float = 1.5,
    read_max: int = 8192,
) -> tuple[int | None, dict[str, str], bytes, str]:
    """Send raw protocol bytes over a native TCP socket after passing SafetyGate."""
    v_host, v_port, _ = assert_safe_sandbox_target(
        (host, port),
        sandbox_port=sandbox_port,
        extra_protected_ports=extra_protected_ports,
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((_IPV4_LOOPBACK_DIAL_HOST, v_port))
        try:
            sock.sendall(payload)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            pass
        chunks: list[bytes] = []
        remaining = read_max
        outcome = "response"
        while remaining > 0:
            try:
                piece = sock.recv(min(2048, remaining))
            except (TimeoutError, socket.timeout):
                outcome = "read_timeout"
                break
            except (ConnectionResetError, ConnectionAbortedError) as exc:
                outcome = type(exc).__name__
                break
            if not piece:
                if not chunks:
                    outcome = "eof_closed"
                break
            chunks.append(piece)
            remaining -= len(piece)
            joined = b"".join(chunks)
            code, hdrs, body = _parse_raw_http_head(joined)
            if code is not None and "content-length" in hdrs:
                try:
                    clen = int(hdrs["content-length"])
                    if len(body) >= clen:
                        break
                except ValueError:
                    pass
    raw_resp = b"".join(chunks)
    code, hdrs, body = _parse_raw_http_head(raw_resp)
    return code, hdrs, body, outcome


def _quick_health_probe(
    host: str,
    port: int,
    health_path: str,
    *,
    sandbox_port: int | None = None,
    extra_protected_ports: Iterable[int] | None = None,
    timeout: float = 2.0,
) -> tuple[int | None, float, str]:
    """Send a clean HTTP/1.1 GET health probe and return (status_code, latency_ms, preview)."""
    v_host, v_port, _ = assert_safe_sandbox_target(
        (host, port),
        sandbox_port=sandbox_port,
        extra_protected_ports=extra_protected_ports,
    )
    health_path = _validate_http_request_path("health_path", health_path)
    t0 = time.perf_counter_ns()
    conn = http.client.HTTPConnection(_IPV4_LOOPBACK_DIAL_HOST, v_port, timeout=timeout)
    try:
        conn.request(
            "GET",
            health_path,
            headers={"Host": f"{v_host}:{v_port}", "Connection": "close"},
        )
        resp = conn.getresponse()
        data = resp.read(2048)
        dt_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
        return int(resp.status), dt_ms, data.decode("utf-8", errors="replace")[:180]
    except Exception as exc:
        dt_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
        return None, dt_ms, f"{type(exc).__name__}: {exc}"
    finally:
        conn.close()


def run_chaos_fuzz(
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    url: str | None = None,
    sandbox_port: int | None = None,
    extra_protected_ports: Iterable[int] | None = None,
    health_path: str = "/health",
    protected_path: str = "/api/stats",
    post_path: str = "/api/echo",
    auth_header_name: str = "X-Sandbox-Token",
    valid_token: str | None = None,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Run all 8 native-socket protocol malformed-packet & chaos fault-injection attacks."""
    if url:
        v_host, v_port, parsed_p = assert_safe_sandbox_target(
            url,
            sandbox_port=sandbox_port,
            extra_protected_ports=extra_protected_ports,
        )
        if parsed_p and parsed_p != "/" and health_path == "/health":
            health_path = parsed_p
    else:
        v_host, v_port, _ = assert_safe_sandbox_target(
            (host, port),
            sandbox_port=sandbox_port,
            extra_protected_ports=extra_protected_ports,
        )

    health_path = _validate_http_request_path("health_path", health_path)
    protected_path = _validate_http_request_path("protected_path", protected_path)
    post_path = _validate_http_request_path("post_path", post_path)
    auth_header_name, _ = _validate_http_header_pair(auth_header_name, "")
    if valid_token is not None:
        _, valid_token = _validate_http_header_pair(auth_header_name, valid_token)

    sbx_lock = sandbox_port if sandbox_port is not None else v_port
    suite_t0 = time.perf_counter_ns()
    vectors: list[dict[str, Any]] = []

    pre_status, pre_ms, _ = _quick_health_probe(
        v_host,
        v_port,
        health_path,
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
        timeout=timeout,
    )

    # Attack 1: Oversized Request Line (>64 KB garbage URI)
    t0 = time.perf_counter_ns()
    giant_uri = b"GET /" + (b"A" * 68000) + b"?fuzz=" + (b"Z" * 4096) + b" HTTP/1.1\r\n"
    payload_1 = giant_uri + f"Host: {v_host}:{v_port}\r\nConnection: close\r\n\r\n".encode("ascii")
    c1, _, _, out1 = _raw_tcp_send_recv(
        v_host,
        v_port,
        payload_1,
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
        timeout=timeout,
    )
    ok_1 = (c1 is None and out1 in ("eof_closed", "ConnectionResetError", "ConnectionAbortedError")) or (
        c1 is not None and 400 <= c1 < 500
    )
    vectors.append(
        {
            "id": "01_oversized_request_line",
            "title": "超长请求行 (>64 KB 垃圾 URI)",
            "passed": bool(ok_1),
            "observed_status": c1 if c1 is not None else out1,
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000.0, 3),
            "detail": f"Sent {len(payload_1)}B URI line -> status={c1 if c1 is not None else out1} (0 5xx, 0 2xx)",
        }
    )

    # Attack 2: Illegal Binary Garbage Headers & Corrupt Request Frame
    t0 = time.perf_counter_ns()
    payload_2a = (
        f"GET {health_path} HTTP/1.1\r\nHost: {v_host}:{v_port}\r\n".encode("ascii")
        + b"X-\xff\xfe\x00Corrupt-\x01\x7f: \x80\x9f\xff\x00\r\n"
        + b"MalformedHeaderWithoutColon\x00\xff\xfe\r\nConnection: close\r\n\r\n"
    )
    payload_2b = b"\xff\x00\xfe\xfd\x89PNG\r\n\x1a\n\x00BAD_HTTP_FRAME\x7f\xff\r\n\r\n"
    c2a, _, _, out2a = _raw_tcp_send_recv(
        v_host,
        v_port,
        payload_2a,
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
        timeout=timeout,
    )
    c2b, _, _, out2b = _raw_tcp_send_recv(
        v_host,
        v_port,
        payload_2b,
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
        timeout=timeout,
    )
    no_5xx_2 = (c2a is None or c2a < 500) and (c2b is None or c2b < 500)
    bad_frame_rejected = (c2b is None) or (400 <= c2b < 500)
    ok_2 = bool(no_5xx_2 and bad_frame_rejected)
    vectors.append(
        {
            "id": "02_malformed_binary_headers",
            "title": "非法二进制乱码请求头与损坏帧",
            "passed": ok_2,
            "observed_status": f"hdr={c2a or out2a}, frame={c2b or out2b}",
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000.0, 3),
            "detail": f"Corrupt headers->{c2a or out2a}; raw binary frame->{c2b or out2b} (0 5xx crash)",
        }
    )

    # Attack 3: Truncated Half-Packet (Mid-Header FIN & Hard TCP RST)
    t0 = time.perf_counter_ns()
    fin_sent = 0
    rst_sent = 0
    assert_safe_sandbox_target(
        (v_host, v_port),
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
    )
    half_hdr = (
        f"POST {post_path} HTTP/1.1\r\nHost: {v_host}:{v_port}\r\nX-Incomplete-Half: ".encode("ascii")
    )
    for i in range(4):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_fin:
            s_fin.settimeout(timeout)
            s_fin.connect((_IPV4_LOOPBACK_DIAL_HOST, v_port))
            s_fin.sendall(half_hdr[: 18 + i * 5])
            try:
                s_fin.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            fin_sent += 1
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_rst:
            s_rst.settimeout(timeout)
            s_rst.connect((_IPV4_LOOPBACK_DIAL_HOST, v_port))
            s_rst.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s_rst.sendall(half_hdr[: 12 + i * 6])
            rst_sent += 1

    mid_status, mid_ms, _ = _quick_health_probe(
        v_host,
        v_port,
        health_path,
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
        timeout=timeout,
    )
    ok_3 = mid_status == 200
    vectors.append(
        {
            "id": "03_truncated_half_packet_rst_fin",
            "title": "截断半包 (半截 Headers 直接 FIN / RST 断连)",
            "passed": ok_3,
            "observed_status": f"FINx{fin_sent}+RSTx{rst_sent} -> health={mid_status}",
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000.0, 3),
            "detail": f"Injected {fin_sent} FIN + {rst_sent} hard RST mid-header aborts; immediate health={mid_status} ({mid_ms}ms)",
        }
    )

    # Attack 4: Declared Huge Content-Length Without Body (Slow/Stall Anti-Hang)
    t0 = time.perf_counter_ns()
    auth_line = f"{auth_header_name}: {valid_token}\r\n" if valid_token else ""
    huge_clen_req = (
        f"POST {post_path} HTTP/1.1\r\n"
        f"Host: {v_host}:{v_port}\r\n"
        f"{auth_line}"
        f"Content-Type: application/json\r\n"
        f"Content-Length: 104857600\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("utf-8")
    c4a, _, _, out4a = _raw_tcp_send_recv(
        v_host,
        v_port,
        huge_clen_req,
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
        timeout=0.35,
    )

    stalled_req = (
        f"POST {post_path} HTTP/1.1\r\n"
        f"Host: {v_host}:{v_port}\r\n"
        f"{auth_line}"
        f"Content-Type: application/json\r\n"
        f"Content-Length: 16384\r\n"
        f"Connection: close\r\n\r\n"
        f'{{"partial":'
    ).encode("utf-8")
    parallel_health_code: int | None = None
    parallel_health_ms = 0.0
    assert_safe_sandbox_target(
        (v_host, v_port),
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as slow_sock:
        slow_sock.settimeout(timeout)
        slow_sock.connect((_IPV4_LOOPBACK_DIAL_HOST, v_port))
        slow_sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        try:
            slow_sock.sendall(stalled_req)
        except OSError:
            pass
        time.sleep(0.06)
        parallel_health_code, parallel_health_ms, _ = _quick_health_probe(
            v_host,
            v_port,
            health_path,
            sandbox_port=sbx_lock,
            extra_protected_ports=extra_protected_ports,
            timeout=1.2,
        )

    no_5xx_4 = c4a is None or (400 <= c4a < 500)
    ok_4 = bool(no_5xx_4 and parallel_health_code == 200)
    vectors.append(
        {
            "id": "04_oversized_clen_no_body",
            "title": "声明超大 Content-Length 不发体 (慢速/截断防卡死)",
            "passed": ok_4,
            "observed_status": f"100MB->{c4a or out4a}, concurrent_health={parallel_health_code}",
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000.0, 3),
            "detail": f"100MiB empty body->{c4a or out4a}; concurrent probe during stalled body={parallel_health_code} ({parallel_health_ms}ms)",
        }
    )

    # Attack 5: Path Traversal (Literal ../../etc/passwd & Double-Encoded %252e%252e%252f)
    t0 = time.perf_counter_ns()
    traversal_uris = (
        "/../../etc/passwd",
        "/assets/../../chaos_bench.py",
        "/%2e%2e/%2e%2e/Windows/win.ini",
        "/%252e%252e%252f%252e%252e%252fetc%252fpasswd",
    )
    trav_codes: list[str] = []
    trav_leaked = False
    trav_5xx = False
    for turi in traversal_uris:
        raw_t = (
            f"GET {turi} HTTP/1.1\r\nHost: {v_host}:{v_port}\r\nConnection: close\r\n\r\n"
        ).encode("ascii")
        tc, _, tbody, tout = _raw_tcp_send_recv(
            v_host,
            v_port,
            raw_t,
            sandbox_port=sbx_lock,
            extra_protected_ports=extra_protected_ports,
            timeout=timeout,
        )
        trav_codes.append(str(tc if tc is not None else tout))
        body_txt = tbody.decode("utf-8", errors="replace").lower()
        if tc is not None and 200 <= tc < 300:
            trav_leaked = True
        if any(sig in body_txt for sig in ("root:x:0:0", "[extensions]", "def assert_safe_sandbox_target")):
            trav_leaked = True
        if tc is not None and tc >= 500:
            trav_5xx = True

    ok_5 = (not trav_leaked) and (not trav_5xx)
    vectors.append(
        {
            "id": "05_path_traversal_double_encode",
            "title": "路径穿越 (/../../etc/passwd 与双重编码 %252e%252e%252f)",
            "passed": ok_5,
            "observed_status": "/".join(trav_codes),
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000.0, 3),
            "detail": f"4 unnormalized & double-encoded traversal probes -> [{', '.join(trav_codes)}], leaked={trav_leaked}",
        }
    )

    # Attack 6: Cross-Origin CSRF + Spoofed Host DNS Rebinding
    t0 = time.perf_counter_ns()
    rebind_api = (
        f"GET {protected_path} HTTP/1.1\r\n"
        f"Host: evil.example\r\n"
        f"Origin: http://evil.example\r\n"
        f"Sec-Fetch-Site: cross-site\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    rebind_preflight = (
        f"OPTIONS {protected_path} HTTP/1.1\r\n"
        f"Host: evil.example\r\n"
        f"Origin: http://evil.example\r\n"
        f"Access-Control-Request-Method: POST\r\n"
        f"Access-Control-Request-Headers: {auth_header_name.lower()},content-type\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")
    rebind_health = (
        f"GET {health_path} HTTP/1.1\r\n"
        f"Host: evil.example\r\n"
        f"Origin: http://evil.example\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")

    c6_api, h6_api, _, out6_api = _raw_tcp_send_recv(
        v_host,
        v_port,
        rebind_api,
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
        timeout=timeout,
    )
    c6_opt, h6_opt, _, out6_opt = _raw_tcp_send_recv(
        v_host,
        v_port,
        rebind_preflight,
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
        timeout=timeout,
    )
    c6_hlth, _, _, _ = _raw_tcp_send_recv(
        v_host,
        v_port,
        rebind_health,
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
        timeout=timeout,
    )

    acao_api = h6_api.get("access-control-allow-origin", "")
    acao_opt = h6_opt.get("access-control-allow-origin", "")
    cors_exposed = any(v in ("*", "http://evil.example") for v in (acao_api.lower(), acao_opt.lower()))
    api_leaked_2xx = c6_api is not None and 200 <= c6_api < 300
    any_5xx_6 = (
        (c6_api is not None and c6_api >= 500)
        or (c6_hlth is not None and c6_hlth >= 500)
        or (c6_opt is not None and c6_opt >= 500 and c6_opt != 501)
    )
    strict_l7_host_gate = c6_hlth == 403
    ok_6 = (not cors_exposed) and (not api_leaked_2xx) and (not any_5xx_6)
    posture_6 = "L7 Host+Origin 403 Shield" if strict_l7_host_gate else "Auth+No-CORS Shield (Health Host-Permissive)"
    vectors.append(
        {
            "id": "06_cors_dns_rebinding",
            "title": "跨站 Origin + 伪造 Host: evil.example DNS Rebinding",
            "passed": ok_6,
            "observed_status": f"api={c6_api or out6_api}, opt={c6_opt or out6_opt}",
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000.0, 3),
            "detail": f"API->{c6_api or out6_api}, OPTIONS->{c6_opt or out6_opt}, CORS-leak={cors_exposed} ({posture_6})",
        }
    )

    # Attack 7: Concurrent Missing / Wrong / Malformed Token Storm
    t0 = time.perf_counter_ns()
    storm_tokens: tuple[bytes | None, ...] = (
        None,
        b"",
        b"wrong-short-tok",
        b"0" * 32,
        b"admin' OR '1'='1' --",
        b"\xff\xfeNonAsciiBinaryToken",
    )
    storm_total = 36
    storm_workers = 12
    storm_idx = itertools.count(0)
    storm_lock = threading.Lock()
    penetration_2xx = 0
    server_5xx = 0
    rejected_4xx = 0
    dropped_eof = 0

    def _storm_worker() -> None:
        nonlocal penetration_2xx, server_5xx, rejected_4xx, dropped_eof
        while True:
            i = next(storm_idx)
            if i >= storm_total:
                break
            tok_variant = storm_tokens[i % len(storm_tokens)]
            hdr_lines = [
                f"GET {protected_path} HTTP/1.1\r\n".encode("ascii"),
                f"Host: {v_host}:{v_port}\r\n".encode("ascii"),
                b"Connection: close\r\n",
            ]
            if tok_variant is not None:
                hdr_lines.append(auth_header_name.encode("ascii") + b": " + tok_variant + b"\r\n")
            hdr_lines.append(b"\r\n")
            sc, _, _, _ = _raw_tcp_send_recv(
                v_host,
                v_port,
                b"".join(hdr_lines),
                sandbox_port=sbx_lock,
                extra_protected_ports=extra_protected_ports,
                timeout=timeout,
            )
            with storm_lock:
                if sc is None:
                    dropped_eof += 1
                elif 200 <= sc < 300:
                    penetration_2xx += 1
                elif sc >= 500:
                    server_5xx += 1
                elif 400 <= sc < 500:
                    rejected_4xx += 1

    s_threads = [threading.Thread(target=_storm_worker, daemon=True) for _ in range(storm_workers)]
    for st in s_threads:
        st.start()
    for st in s_threads:
        st.join()

    ok_7 = (penetration_2xx == 0) and (server_5xx == 0) and ((rejected_4xx + dropped_eof) == storm_total)
    note_7 = (
        f"{storm_total} concurrent unauth blasts -> 4xx={rejected_4xx}, conn_drop={dropped_eof}, 2xx_bypass={penetration_2xx}, 5xx={server_5xx}"
    )
    if dropped_eof > 0:
        note_7 += " [Note: >0x7F token byte caused connection drop rather than 401]"
    vectors.append(
        {
            "id": "07_auth_storm_missing_wrong_token",
            "title": "缺令牌/错令牌并发冲击 (零鉴权穿透、零 500 崩溃)",
            "passed": ok_7,
            "observed_status": f"4xx={rejected_4xx}, drop={dropped_eof}, 2xx=0, 5xx=0"
            if ok_7
            else f"2xx={penetration_2xx}, 5xx={server_5xx}",
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000.0, 3),
            "detail": note_7,
        }
    )

    # Attack 8: Immediate Post-Chaos Normal Health & Authenticated Liveness Probe
    t0 = time.perf_counter_ns()
    post_status, post_ms, post_preview = _quick_health_probe(
        v_host,
        v_port,
        health_path,
        sandbox_port=sbx_lock,
        extra_protected_ports=extra_protected_ports,
        timeout=timeout,
    )
    auth_ok = True
    auth_status_note = ""
    if valid_token:
        ac, _, _, aout = _raw_tcp_send_recv(
            v_host,
            v_port,
            (
                f"GET {protected_path} HTTP/1.1\r\n"
                f"Host: {v_host}:{v_port}\r\n"
                f"{auth_header_name}: {valid_token}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("utf-8"),
            sandbox_port=sbx_lock,
            extra_protected_ports=extra_protected_ports,
            timeout=timeout,
        )
        auth_ok = ac == 200
        auth_status_note = f", auth_probe={ac or aout}"

    ok_8 = (post_status == 200) and auth_ok
    vectors.append(
        {
            "id": "08_post_chaos_health_probe",
            "title": "混沌轰炸后即时健康探针 (零死锁、零崩溃、health==200)",
            "passed": ok_8,
            "observed_status": post_status if post_status is not None else "DEAD",
            "elapsed_ms": round((time.perf_counter_ns() - t0) / 1_000_000.0, 3),
            "detail": f"post_chaos_health={post_status} in {post_ms}ms{auth_status_note}; body={redact_text(post_preview)}",
        }
    )

    passed_cnt = sum(1 for v in vectors if v["passed"])
    total_cnt = len(vectors)
    survived = (post_status == 200) and (passed_cnt == total_cnt)

    return {
        "host": v_host,
        "port": v_port,
        "health_path": health_path,
        "protected_path": protected_path,
        "pre_chaos_health": pre_status,
        "pre_chaos_health_ms": pre_ms,
        "post_chaos_health": post_status,
        "post_chaos_health_ms": post_ms,
        "vectors_total": total_cnt,
        "vectors_passed": passed_cnt,
        "survival_rate_pct": round((passed_cnt / total_cnt) * 100.0, 2) if total_cnt else 0.0,
        "survived": survived,
        "elapsed_ms": round((time.perf_counter_ns() - suite_t0) / 1_000_000.0, 3),
        "vectors": vectors,
    }


# ---------------------------------------------------------------------------
# 6. Isolated Ephemeral Sandbox Harnesses (suite-self-bench)
# ---------------------------------------------------------------------------


@dataclass
class SandboxErrorTelemetry:
    """In-memory observer attached to temporary sandbox server instances."""

    peer_aborts: int = 0
    unhandled_exceptions: int = 0
    exception_types: list[str] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def attach(self, server: socketserver.BaseServer) -> None:
        def _observed_handle_error(request: Any, client_address: Any) -> None:
            exc = sys.exc_info()[1]
            with self._lock:
                if isinstance(
                    exc,
                    (
                        ConnectionResetError,
                        ConnectionAbortedError,
                        BrokenPipeError,
                        TimeoutError,
                        socket.timeout,
                    ),
                ):
                    self.peer_aborts += 1
                elif exc is not None:
                    self.unhandled_exceptions += 1
                    label = f"{type(exc).__name__}: {redact_text(str(exc))[:120]}"
                    if len(self.exception_types) < 8:
                        self.exception_types.append(label)

        server.handle_error = _observed_handle_error  # type: ignore[method-assign]


class ReferenceHardenedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Built-in reference HTTP/1.1 Keep-Alive hardened microservice for baseline comparison."""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, host: str, port: int, token: str, state_dir: Path) -> None:
        self.token = token
        self.state_dir = state_dir
        self._hits = 0
        self._lock = threading.Lock()
        super().__init__((host, port), self._build_handler())

    def _build_handler(self) -> type[http.server.BaseHTTPRequestHandler]:
        srv = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 2.0

            def setup(self) -> None:
                super().setup()
                self._hosts = {f"127.0.0.1:{srv.server_port}", f"localhost:{srv.server_port}"}
                self._origins = {
                    f"http://127.0.0.1:{srv.server_port}",
                    f"http://localhost:{srv.server_port}",
                }

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _reply(self, code: int, payload: Mapping[str, Any], *, close: bool = False) -> None:
                raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                if close:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(raw)

            def _security_gate(self) -> tuple[str, int] | None:
                host_hdr = (self.headers.get("Host") or "").strip().lower()
                if host_hdr not in self._hosts:
                    return ("host_not_allowed", 403)
                origin_hdr = self.headers.get("Origin")
                if origin_hdr is not None and origin_hdr.strip().lower() not in self._origins:
                    return ("cross_origin_blocked", 403)
                sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                if sfs and sfs not in ("same-origin", "none"):
                    return ("cross_site_blocked", 403)

                raw_path = urllib.parse.urlsplit(self.path).path
                dec1 = urllib.parse.unquote(raw_path)
                dec2 = urllib.parse.unquote(dec1)
                for candidate in (raw_path, dec1, dec2):
                    if ".." in candidate or "\\" in candidate or "\x00" in candidate:
                        return ("path_traversal_blocked", 400)
                return None

            def _require_token(self) -> bool:
                supplied = self.headers.get("X-Sandbox-Token") or ""
                if not supplied:
                    self._reply(401, {"ok": False, "error": "missing_token"})
                    return False
                ok = hmac.compare_digest(
                    supplied.encode("utf-8", errors="surrogateescape"),
                    srv.token.encode("utf-8", errors="surrogateescape"),
                )
                if not ok:
                    self._reply(401, {"ok": False, "error": "invalid_token"})
                    return False
                return True

            def do_OPTIONS(self) -> None:
                gate = self._security_gate()
                if gate is not None:
                    self._reply(gate[1], {"ok": False, "error": gate[0]}, close=True)
                    return
                self._reply(204, {"ok": True})

            def do_GET(self) -> None:
                gate = self._security_gate()
                if gate is not None:
                    self._reply(gate[1], {"ok": False, "error": gate[0]}, close=True)
                    return
                path = urllib.parse.urlsplit(self.path).path
                if path == "/health":
                    self._reply(200, {"ok": True, "service": "reference-hardened", "port": srv.server_port})
                    return
                if path == "/api/vault":
                    if not self._require_token():
                        return
                    with srv._lock:
                        srv._hits += 1
                        hits = srv._hits
                    self._reply(200, {"ok": True, "hits": hits, "mode": "sandbox"})
                    return
                self._reply(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:
                gate = self._security_gate()
                if gate is not None:
                    self._reply(gate[1], {"ok": False, "error": gate[0]}, close=True)
                    return
                if not self._require_token():
                    return
                path = urllib.parse.urlsplit(self.path).path
                if path != "/api/echo":
                    self._reply(404, {"ok": False, "error": "not_found"})
                    return
                try:
                    clen = int(self.headers.get("Content-Length") or "-1")
                except ValueError:
                    self._reply(400, {"ok": False, "error": "bad_content_length"}, close=True)
                    return
                if clen < 0 or clen > 65536:
                    self._reply(413 if clen > 65536 else 400, {"ok": False, "error": "body_limit"}, close=True)
                    return
                raw = self.rfile.read(clen) if clen > 0 else b"{}"
                if len(raw) < clen:
                    self._reply(400, {"ok": False, "error": "truncated_body"}, close=True)
                    return
                try:
                    obj = json.loads(raw.decode("utf-8"))
                except Exception:
                    self._reply(400, {"ok": False, "error": "invalid_json"}, close=True)
                    return
                self._reply(200, {"ok": True, "echo_keys": sorted(obj.keys()) if isinstance(obj, dict) else []})

        return Handler


class SqliteRestSandboxServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Built-in SQLite-backed HTTP/1.1 REST microservice sandbox for realistic I/O benchmarking."""

    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, host: str, port: int, token: str, db_path: Path) -> None:
        self.token = token
        self.db_path = db_path
        self._db_lock = threading.Lock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT, tag TEXT)")
        self._conn.executemany(
            "INSERT INTO items (name, tag) VALUES (?, ?)",
            [
                ("p99-latency-guide", "bench"),
                ("chaos-socket-fuzz", "security"),
                ("loopback-sandbox-spec", "bench"),
            ],
        )
        self._conn.commit()
        super().__init__((host, port), self._build_handler())

    def server_close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass
        super().server_close()

    def _build_handler(self) -> type[http.server.BaseHTTPRequestHandler]:
        srv = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 2.0

            def setup(self) -> None:
                super().setup()
                self._hosts = {f"127.0.0.1:{srv.server_port}", f"localhost:{srv.server_port}"}
                self._origins = {
                    f"http://127.0.0.1:{srv.server_port}",
                    f"http://localhost:{srv.server_port}",
                }

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _reply(self, code: int, payload: Mapping[str, Any], *, close: bool = False) -> None:
                raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-Content-Type-Options", "nosniff")
                if close:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(raw)

            def _security_gate(self) -> tuple[str, int] | None:
                host_hdr = (self.headers.get("Host") or "").strip().lower()
                if host_hdr not in self._hosts:
                    return ("host_not_allowed", 403)
                origin_hdr = self.headers.get("Origin")
                if origin_hdr is not None and origin_hdr.strip().lower() not in self._origins:
                    return ("cross_origin_blocked", 403)
                raw_path = urllib.parse.urlsplit(self.path).path
                dec1 = urllib.parse.unquote(raw_path)
                dec2 = urllib.parse.unquote(dec1)
                for cand in (raw_path, dec1, dec2):
                    if ".." in cand or "\\" in cand or "\x00" in cand:
                        return ("path_traversal_blocked", 400)
                return None

            def _require_token(self) -> bool:
                supplied = self.headers.get("X-API-Token") or ""
                if not supplied or not hmac.compare_digest(
                    supplied.encode("utf-8", errors="surrogateescape"),
                    srv.token.encode("utf-8", errors="surrogateescape"),
                ):
                    self._reply(401, {"ok": False, "error": "unauthorized"})
                    return False
                return True

            def do_OPTIONS(self) -> None:
                gate = self._security_gate()
                if gate is not None:
                    self._reply(gate[1], {"ok": False, "error": gate[0]}, close=True)
                    return
                self._reply(204, {"ok": True})

            def do_GET(self) -> None:
                gate = self._security_gate()
                if gate is not None:
                    self._reply(gate[1], {"ok": False, "error": gate[0]}, close=True)
                    return
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path == "/health":
                    self._reply(200, {"ok": True, "service": "sqlite-rest-sandbox", "port": srv.server_port})
                    return
                if parsed.path == "/api/items":
                    if not self._require_token():
                        return
                    qs = urllib.parse.parse_qs(parsed.query)
                    tag = (qs.get("tag") or ["bench"])[0][:32]
                    with srv._db_lock:
                        rows = srv._conn.execute(
                            "SELECT id, name, tag FROM items WHERE tag = ? LIMIT 10",
                            (tag,),
                        ).fetchall()
                    self._reply(200, {"ok": True, "count": len(rows), "items": [r[1] for r in rows]})
                    return
                self._reply(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:
                gate = self._security_gate()
                if gate is not None:
                    self._reply(gate[1], {"ok": False, "error": gate[0]}, close=True)
                    return
                if not self._require_token():
                    return
                path = urllib.parse.urlsplit(self.path).path
                if path != "/api/items":
                    self._reply(404, {"ok": False, "error": "not_found"})
                    return
                try:
                    clen = int(self.headers.get("Content-Length") or "-1")
                except ValueError:
                    self._reply(400, {"ok": False, "error": "bad_content_length"}, close=True)
                    return
                if clen < 0 or clen > 32768:
                    self._reply(413 if clen > 32768 else 400, {"ok": False, "error": "body_limit"}, close=True)
                    return
                raw = self.rfile.read(clen) if clen > 0 else b"{}"
                if len(raw) < clen:
                    self._reply(400, {"ok": False, "error": "truncated_body"}, close=True)
                    return
                try:
                    obj = json.loads(raw.decode("utf-8"))
                except Exception:
                    self._reply(400, {"ok": False, "error": "invalid_json"}, close=True)
                    return
                self._reply(200, {"ok": True, "accepted": isinstance(obj, dict)})

        return Handler


class BaseSandboxHarness:
    """Context manager guaranteeing isolated TemporaryDirectory & 0 residual ports on exit."""

    name: str = "sandbox"
    description: str = ""

    def __init__(self, *, extra_protected_ports: Iterable[int] | None = None) -> None:
        self.extra_protected_ports = extra_protected_ports
        self.tmp_dir: tempfile.TemporaryDirectory[str] | None = None
        self.root: Path | None = None
        self.port: int = 0
        self.token: str = ""
        self.health_path: str = "/health"
        self.protected_path: str = "/api/vault"
        self.post_path: str = "/api/echo"
        self.auth_header_name: str = "X-Sandbox-Token"
        self.bench_method: str = "GET"
        self.bench_path: str = "/api/vault"
        self.bench_headers: dict[str, str] = {}
        self.bench_body: bytes | None = None
        self.keep_alive: bool = True
        self.telemetry = SandboxErrorTelemetry()
        self.port_released: bool = False
        self._servers: list[tuple[socketserver.BaseServer, threading.Thread]] = []

    def _register_server(self, srv: socketserver.BaseServer, label: str) -> threading.Thread:
        self.telemetry.attach(srv)
        th = threading.Thread(target=srv.serve_forever, name=f"sbx-{label}", daemon=True)
        th.start()
        self._servers.append((srv, th))
        return th

    def start(self) -> None:
        raise NotImplementedError

    def __enter__(self) -> BaseSandboxHarness:
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="chaos_bench_sbx_")
        self.root = Path(os.path.realpath(self.tmp_dir.name))
        try:
            self.start()
        except Exception:
            self.close()
            raise
        return self

    def close(self) -> None:
        for srv, th in reversed(self._servers):
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                th.join(timeout=4.0)
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        self._servers.clear()
        gc.collect()
        if self.port > 0:
            self.port_released = verify_port_closed("127.0.0.1", self.port)
        if self.tmp_dir is not None:
            try:
                self.tmp_dir.cleanup()
            except Exception:
                pass
            self.tmp_dir = None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class ReferenceSandboxHarness(BaseSandboxHarness):
    name = "ReferenceHardened"
    description = "内置 HTTP/1.1 Keep-Alive 全加固基准靶标 (L7 Host/Origin + 双重解码防穿越 + 恒时鉴权)"

    def start(self) -> None:
        assert self.root is not None
        self.port = allocate_sandbox_port(extra_protected_ports=self.extra_protected_ports)
        self.token = secrets.token_hex(16)
        srv = ReferenceHardenedServer("127.0.0.1", self.port, self.token, self.root)
        self._register_server(srv, "reference")
        self.health_path = "/health"
        self.protected_path = "/api/vault"
        self.post_path = "/api/echo"
        self.auth_header_name = "X-Sandbox-Token"
        self.bench_method = "GET"
        self.bench_path = "/api/vault"
        self.bench_headers = {"X-Sandbox-Token": self.token}
        self.bench_body = None
        self.keep_alive = True


class SqliteRestSandboxHarness(BaseSandboxHarness):
    name = "SqliteRestSandbox"
    description = "内置 SQLite WAL 临时存储 REST 沙盒 (验证带并发锁与磁盘查询的 P99 尾延迟与混沌存活)"

    def start(self) -> None:
        assert self.root is not None
        self.port = allocate_sandbox_port(extra_protected_ports=self.extra_protected_ports)
        self.token = secrets.token_hex(16)
        db_path = self.root / "sandbox_items.sqlite"
        srv = SqliteRestSandboxServer("127.0.0.1", self.port, self.token, db_path)
        self._register_server(srv, "sqlite-rest")
        self.health_path = "/health"
        self.protected_path = "/api/items"
        self.post_path = "/api/items"
        self.auth_header_name = "X-API-Token"
        self.bench_method = "GET"
        self.bench_path = "/api/items?tag=bench"
        self.bench_headers = {"X-API-Token": self.token}
        self.bench_body = None
        self.keep_alive = True


SANDBOX_REGISTRY: dict[str, Callable[..., BaseSandboxHarness]] = {
    "reference": ReferenceSandboxHarness,
    "sqlite-rest": SqliteRestSandboxHarness,
}


def resolve_sandbox_targets(spec: str = "all") -> list[str]:
    """Resolve comma-separated target names or 'all' into available sandbox harness keys."""
    raw = (spec or "all").strip().lower()
    if raw == "all":
        return ["reference", "sqlite-rest"]
    chosen: list[str] = []
    for part in raw.split(","):
        k = part.strip().lower()
        if not k:
            continue
        if k not in SANDBOX_REGISTRY:
            raise ValueError(f"Unknown sandbox target {k!r}; choose from {sorted(SANDBOX_REGISTRY)}")
        if k not in chosen:
            chosen.append(k)
    if not chosen:
        raise ValueError("No sandbox targets selected")
    return chosen


def run_suite_self_bench(
    *,
    targets: Sequence[str] | str = "all",
    total_requests: int = 240,
    concurrency: int = 16,
    timeout: float = 3.0,
    extra_protected_ports: Iterable[int] | None = None,
) -> dict[str, Any]:
    """Spin up isolated sandboxes, run P99 load + 8-vector chaos, and verify 0 residual ports."""
    target_keys = (
        resolve_sandbox_targets(targets)
        if isinstance(targets, str)
        else [str(t) for t in targets]
    )
    effective_protected = build_protected_ports(extra_protected_ports)
    started_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    suite_t0 = time.perf_counter_ns()
    results: list[dict[str, Any]] = []
    residual_ports: list[int] = []

    for key in target_keys:
        harness = SANDBOX_REGISTRY[key](extra_protected_ports=effective_protected)
        sbx_port = 0
        with harness:
            sbx_port = harness.port
            bench_url = f"http://127.0.0.1:{sbx_port}{harness.bench_path}"
            load_res = run_load_test(
                bench_url,
                sandbox_port=sbx_port,
                extra_protected_ports=effective_protected,
                method=harness.bench_method,
                total_requests=total_requests,
                concurrency=concurrency,
                timeout=timeout,
                headers=harness.bench_headers,
                body=harness.bench_body,
                keep_alive=harness.keep_alive,
                warmup_requests=4,
            )
            chaos_res = run_chaos_fuzz(
                "127.0.0.1",
                sbx_port,
                sandbox_port=sbx_port,
                extra_protected_ports=effective_protected,
                health_path=harness.health_path,
                protected_path=harness.protected_path,
                post_path=harness.post_path,
                auth_header_name=harness.auth_header_name,
                valid_token=harness.token,
                timeout=min(timeout, 2.0),
            )
            err_obs = {
                "peer_aborts": harness.telemetry.peer_aborts,
                "handler_exceptions": harness.telemetry.unhandled_exceptions,
                "exception_samples": list(harness.telemetry.exception_types),
            }

        closed_ok = harness.port_released and verify_port_closed("127.0.0.1", sbx_port)
        if not closed_ok:
            residual_ports.append(sbx_port)

        results.append(
            {
                "key": key,
                "service_name": harness.name,
                "description": harness.description,
                "sandbox_port": sbx_port,
                "port_released": closed_ok,
                "bench_endpoint": f"{harness.bench_method} {harness.bench_path}",
                "load_test": load_res,
                "chaos_fuzz": chaos_res,
                "server_error_telemetry": err_obs,
            }
        )

    total_vectors = sum(r["chaos_fuzz"]["vectors_total"] for r in results)
    passed_vectors = sum(r["chaos_fuzz"]["vectors_passed"] for r in results)
    all_survived = all(r["chaos_fuzz"]["survived"] for r in results)
    all_ports_released = len(residual_ports) == 0 and all(r["port_released"] for r in results)
    any_thread_leak = any(r["load_test"]["resource_delta"]["thread_leak_suspected"] for r in results)

    report = {
        "schema_version": "chaos-bench.v1",
        "tool_version": __version__,
        "generated_at_utc": started_utc,
        "elapsed_sec": round((time.perf_counter_ns() - suite_t0) / 1_000_000_000.0, 3),
        "config": {
            "targets": list(target_keys),
            "requests_per_target": int(total_requests),
            "concurrency": int(concurrency),
            "timeout_sec": float(timeout),
            "min_sandbox_port": MIN_SANDBOX_PORT,
            "protected_ports_count": len(effective_protected),
        },
        "summary": {
            "services_tested": len(results),
            "total_load_requests": sum(r["load_test"]["total_requests"] for r in results),
            "total_2xx_responses": sum(r["load_test"]["success_2xx"] for r in results),
            "chaos_vectors_total": total_vectors,
            "chaos_vectors_passed": passed_vectors,
            "chaos_survival_rate_pct": round((passed_vectors / total_vectors) * 100.0, 2)
            if total_vectors
            else 0.0,
            "all_services_survived": all_survived,
            "all_post_chaos_health_200": all(
                r["chaos_fuzz"]["post_chaos_health"] == 200 for r in results
            ),
            "residual_listening_ports": residual_ports,
            "all_ports_released": all_ports_released,
            "zero_thread_leaks": not any_thread_leak,
            "peak_qps": max((r["load_test"]["qps"] for r in results), default=0.0),
            "lowest_p99_ms": min((r["load_test"]["p99_ms"] for r in results), default=0.0),
        },
        "services": results,
    }
    return redact_obj(report)


# ---------------------------------------------------------------------------
# 7. Deep Slate-Blue (#0f172a / #162033) Self-Contained HTML + Inline SVG Report
# ---------------------------------------------------------------------------


def _esc(val: Any) -> str:
    """Redact sensitive data first, then apply strict HTML entity + quote escaping."""
    return html.escape(redact_text(str(val if val is not None else "")), quote=True)


def _render_latency_svg(service_name: str, load_data: Mapping[str, Any]) -> str:
    """Render a pure inline SVG latency distribution histogram with P50 / P95 / P99 rulers."""
    hist = load_data.get("histogram") or {}
    buckets = hist.get("buckets") or []
    d_min = float(hist.get("domain_min_ms", 0.0))
    d_max = max(float(hist.get("domain_max_ms", 1.0)), d_min + 1e-4)
    span = d_max - d_min

    p50 = float(load_data.get("p50_ms", 0.0))
    p95 = float(load_data.get("p95_ms", 0.0))
    p99 = float(load_data.get("p99_ms", 0.0))

    width, height = 760, 236
    pad_l, pad_r, pad_t, pad_b = 48, 26, 36, 40
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    base_y = pad_t + plot_h

    max_count = max((int(b.get("count", 0)) for b in buckets), default=1)
    max_count = max(max_count, 1)
    n_bins = max(len(buckets), 1)
    slot_w = plot_w / n_bins
    bar_w = max(6.0, slot_w - 5.0)

    svg_parts: list[str] = [
        f'<svg class="hist-svg" viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="{_esc(service_name)} Latency Histogram">',
        f'<rect x="0" y="0" width="{width}" height="{height}" rx="10" fill="#111a2e" stroke="#24324a" stroke-width="1"/>',
    ]

    for frac, label_cnt in ((0.0, 0), (0.5, round(max_count * 0.5)), (1.0, max_count)):
        gy = round(base_y - frac * plot_h, 2)
        svg_parts.append(
            f'<line x1="{pad_l}" y1="{gy}" x2="{width - pad_r}" y2="{gy}" stroke="#233149" stroke-width="1" stroke-dasharray="3,3"/>'
        )
        svg_parts.append(
            f'<text x="{pad_l - 8}" y="{gy + 4}" text-anchor="end" fill="#94a3b8" font-size="11" font-family="ui-monospace,Consolas,monospace">{label_cnt}</text>'
        )

    for i, b in enumerate(buckets):
        cnt = int(b.get("count", 0))
        bh = round((cnt / max_count) * (plot_h - 14), 2) if cnt > 0 else 0.0
        bx = round(pad_l + i * slot_w + (slot_w - bar_w) / 2.0, 2)
        by = round(base_y - bh, 2)
        is_ov = bool(b.get("is_overflow", False))
        fill_col = "#6366f1" if is_ov else "#38bdf8"
        opacity = "0.88" if cnt > 0 else "0.18"
        if bh > 0:
            svg_parts.append(
                f'<rect x="{bx}" y="{by}" width="{round(bar_w, 2)}" height="{bh}" rx="3" fill="{fill_col}" fill-opacity="{opacity}"/>'
            )
        if i in (0, n_bins // 2, n_bins - 1):
            tick_val = float(b.get("low_ms" if i < n_bins - 1 else "high_ms", 0.0))
            suffix = "+" if (is_ov and i == n_bins - 1) else ""
            tx = round(bx + bar_w / 2.0, 2)
            svg_parts.append(
                f'<text x="{tx}" y="{base_y + 18}" text-anchor="middle" fill="#94a3b8" font-size="11" font-family="ui-monospace,Consolas,monospace">{tick_val:.2f}{suffix}ms</text>'
            )

    svg_parts.append(
        f'<line x1="{pad_l}" y1="{base_y}" x2="{width - pad_r}" y2="{base_y}" stroke="#334155" stroke-width="1.2"/>'
    )

    rulers = (
        ("P50", p50, "#22c55e", pad_t - 22, 0),
        ("P95", p95, "#f59e0b", pad_t - 4, 18),
        ("P99", p99, "#f43f5e", pad_t + 14, 36),
    )
    for tag, val_ms, col, _unused, y_offset in rulers:
        norm = (val_ms - d_min) / span
        norm = max(0.0, min(1.0, norm))
        rx = round(pad_l + norm * plot_w, 2)
        badge_y = pad_t + 4 + y_offset
        anchor = "end" if norm > 0.76 else ("start" if norm < 0.22 else "middle")
        dx = -6 if anchor == "end" else (6 if anchor == "start" else 0)
        svg_parts.append(
            f'<line x1="{rx}" y1="{pad_t - 6}" x2="{rx}" y2="{base_y}" stroke="{col}" stroke-width="1.8" stroke-dasharray="5,3"/>'
        )
        svg_parts.append(
            f'<text x="{rx + dx}" y="{badge_y}" text-anchor="{anchor}" fill="{col}" font-size="11.5" font-weight="700" font-family="ui-monospace,Consolas,monospace">{tag} {val_ms:.2f}ms</text>'
        )

    svg_parts.append("</svg>")
    return "".join(svg_parts)


def render_html_report(report: Mapping[str, Any]) -> str:
    """Render a refined deep slate-blue (#0f172a / #162033) offline HTML report."""
    safe_rep = redact_obj(report)
    summary = safe_rep.get("summary") or {}
    services: list[dict[str, Any]] = list(safe_rep.get("services") or [])
    cfg = safe_rep.get("config") or {}

    all_ok = bool(summary.get("all_services_survived", False)) and bool(
        summary.get("all_ports_released", False)
    )
    verdict_badge = (
        '<span class="pill pill-pass">ALL SURVIVED · 0 RESIDUAL PORTS</span>'
        if all_ok
        else '<span class="pill pill-fail">ATTENTION · CHECK FAILURES</span>'
    )

    comp_rows: list[str] = []
    for svc in services:
        lt = svc.get("load_test") or {}
        cf = svc.get("chaos_fuzz") or {}
        rd = lt.get("resource_delta") or {}
        port_badge = (
            f'<span class="pill pill-pass">:{_esc(svc.get("sandbox_port"))} CLOSED</span>'
            if svc.get("port_released")
            else f'<span class="pill pill-fail">:{_esc(svc.get("sandbox_port"))} OPEN</span>'
        )
        hlth_code = cf.get("post_chaos_health")
        hlth_badge = (
            f'<span class="pill pill-pass">HTTP {_esc(hlth_code)}</span>'
            if hlth_code == 200
            else f'<span class="pill pill-fail">{_esc(hlth_code)}</span>'
        )
        comp_rows.append(
            f"""
            <tr>
              <td><strong>{_esc(svc.get("service_name"))}</strong><div class="sub">{_esc(svc.get("bench_endpoint"))}</div></td>
              <td>{port_badge}</td>
              <td class="num">{_esc(lt.get("total_requests"))} / c={_esc(lt.get("concurrency"))}</td>
              <td class="num">{_esc(lt.get("success_2xx"))} / {_esc(lt.get("error_count"))} (to:{_esc(lt.get("timeout_count"))})</td>
              <td class="num accent">{float(lt.get("qps", 0.0)):.1f}</td>
              <td class="num">{float(lt.get("min_ms", 0.0)):.2f}</td>
              <td class="num p50">{float(lt.get("p50_ms", 0.0)):.2f}</td>
              <td class="num">{float(lt.get("p90_ms", 0.0)):.2f}</td>
              <td class="num p95">{float(lt.get("p95_ms", 0.0)):.2f}</td>
              <td class="num p99">{float(lt.get("p99_ms", 0.0)):.2f}</td>
              <td class="num">{float(lt.get("p99_9_ms", 0.0)):.2f} / {float(lt.get("max_ms", 0.0)):.2f}</td>
              <td class="num">&Delta;T:{int(rd.get("thread_delta", 0)):+d} &Delta;H:{int(rd.get("handle_delta", 0)):+d} &Delta;M:{float(rd.get("rss_delta_mb", 0.0)):+.2f}MB</td>
              <td>{hlth_badge}</td>
            </tr>
            """
        )

    hist_cards: list[str] = []
    for svc in services:
        lt = svc.get("load_test") or {}
        rd = lt.get("resource_delta") or {}
        err_t = svc.get("server_error_telemetry") or {}
        svg_html = _render_latency_svg(str(svc.get("service_name", "Service")), lt)
        codes_str = ", ".join(f"{_esc(k)}:{_esc(v)}" for k, v in (lt.get("status_codes") or {}).items())
        hist_cards.append(
            f"""
            <article class="card">
              <div class="card-head">
                <div>
                  <h3>{_esc(svc.get("service_name"))} <span class="mono-dim">({_esc(svc.get("bench_endpoint"))})</span></h3>
                  <p class="sub">{_esc(svc.get("description"))}</p>
                </div>
                <div class="head-stats">
                  <span class="metric-chip">QPS <strong>{float(lt.get("qps", 0.0)):.1f}</strong></span>
                  <span class="metric-chip">Conn <strong>{_esc(lt.get("connections_opened"))} open / {_esc(lt.get("requests_reused"))} reused</strong></span>
                  <span class="metric-chip">Codes <strong>{codes_str or "N/A"}</strong></span>
                </div>
              </div>
              {svg_html}
              <div class="foot-meta">
                <span>Threads: {_esc(rd.get("threads_before"))} &rarr; {_esc(rd.get("threads_after"))} (&Delta;{int(rd.get("thread_delta", 0)):+d})</span>
                <span>OS Handles/FDs: {_esc(rd.get("handles_before"))} &rarr; {_esc(rd.get("handles_after"))} (&Delta;{int(rd.get("handle_delta", 0)):+d})</span>
                <span>RSS: {_esc(rd.get("rss_mb_before"))}MB &rarr; {_esc(rd.get("rss_mb_after"))}MB (&Delta;{float(rd.get("rss_delta_mb", 0.0)):+.2f}MB)</span>
                <span>Peer Aborts Handled: {_esc(err_t.get("peer_aborts", 0))} · Handler Exceptions: {_esc(err_t.get("handler_exceptions", 0))}</span>
              </div>
            </article>
            """
        )

    vector_rows: list[str] = []
    if services:
        first_vectors = (services[0].get("chaos_fuzz") or {}).get("vectors") or []
        svc_headers = "".join(f"<th>{_esc(s.get('service_name'))}</th>" for s in services)
        for v_idx, v_meta in enumerate(first_vectors):
            cells: list[str] = []
            for svc in services:
                s_vecs = (svc.get("chaos_fuzz") or {}).get("vectors") or []
                sv = s_vecs[v_idx] if v_idx < len(s_vecs) else {}
                passed = bool(sv.get("passed", False))
                cls = "pill-pass" if passed else "pill-fail"
                lbl = "PASS" if passed else "FAIL"
                cells.append(
                    f'<td><span class="pill {cls}">{lbl}</span> '
                    f'<span class="mono-dim">{_esc(sv.get("observed_status"))} ({_esc(sv.get("elapsed_ms"))}ms)</span>'
                    f'<div class="sub">{_esc(sv.get("detail"))}</div></td>'
                )
            vector_rows.append(
                f"""
                <tr>
                  <td><div class="vec-id">{_esc(v_meta.get("id"))}</div><strong>{_esc(v_meta.get("title"))}</strong></td>
                  {"".join(cells)}
                </tr>
                """
            )
    else:
        svc_headers = "<th>Target</th>"

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>ChaosBench · 本地 HTTP 服务高并发 P99 压测与畸形包混沌实验报告</title>
<style>
  :root {{
    --bg-canvas: #0f172a;
    --bg-card: #162033;
    --bg-panel: #111a2e;
    --border-line: #24324a;
    --text-main: #e2e8f0;
    --text-muted: #94a3b8;
    --accent-cyan: #38bdf8;
    --p50-green: #22c55e;
    --p95-amber: #f59e0b;
    --p99-rose: #f43f5e;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 28px 24px 48px;
    background-color: var(--bg-canvas);
    color: var(--text-main);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif;
    line-height: 1.5;
  }}
  .wrap {{ max-width: 1280px; margin: 0 auto; }}
  header.hero {{
    background: var(--bg-card);
    border: 1px solid var(--border-line);
    border-radius: 14px;
    padding: 22px 26px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    box-shadow: 0 10px 28px rgba(2, 6, 23, 0.42);
  }}
  header.hero h1 {{ margin: 0 0 6px; font-size: 21px; letter-spacing: 0.2px; color: #f8fafc; }}
  .sub {{ color: var(--text-muted); font-size: 12.5px; margin: 2px 0 0; }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 14px;
    margin-top: 18px;
  }}
  .kpi {{
    background: var(--bg-card);
    border: 1px solid var(--border-line);
    border-radius: 12px;
    padding: 15px 18px;
  }}
  .kpi .k-label {{ color: var(--text-muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; }}
  .kpi .k-val {{ font-size: 23px; font-weight: 700; margin-top: 4px; font-family: ui-monospace, Consolas, monospace; }}
  h2.sec-title {{ font-size: 16.5px; margin: 28px 0 12px; color: #f1f5f9; letter-spacing: 0.2px; }}
  .table-box {{
    background: var(--bg-card);
    border: 1px solid var(--border-line);
    border-radius: 12px;
    overflow-x: auto;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 11px 13px; text-align: left; border-bottom: 1px solid var(--border-line); vertical-align: top; }}
  th {{ background: var(--bg-panel); color: #cbd5e1; font-weight: 600; white-space: nowrap; }}
  tr:last-child td {{ border-bottom: none; }}
  td.num {{ font-family: ui-monospace, Consolas, monospace; white-space: nowrap; }}
  td.accent {{ color: var(--accent-cyan); font-weight: 700; }}
  td.p50 {{ color: var(--p50-green); font-weight: 600; }}
  td.p95 {{ color: var(--p95-amber); font-weight: 600; }}
  td.p99 {{ color: var(--p99-rose); font-weight: 700; }}
  .pill {{
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 11.5px;
    font-weight: 700;
    font-family: ui-monospace, Consolas, monospace;
  }}
  .pill-pass {{ background: rgba(34, 197, 94, 0.16); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.36); }}
  .pill-fail {{ background: rgba(244, 63, 94, 0.18); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.42); }}
  .hist-grid {{ display: grid; grid-template-columns: 1fr; gap: 16px; }}
  .card {{
    background: var(--bg-card);
    border: 1px solid var(--border-line);
    border-radius: 12px;
    padding: 18px 20px;
  }}
  .card-head {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    margin-bottom: 12px;
  }}
  .card-head h3 {{ margin: 0; font-size: 15.5px; color: #f8fafc; }}
  .mono-dim {{ font-family: ui-monospace, Consolas, monospace; color: var(--text-muted); font-size: 12px; font-weight: 400; }}
  .head-stats {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .metric-chip {{
    background: var(--bg-panel);
    border: 1px solid var(--border-line);
    border-radius: 8px;
    padding: 4px 10px;
    font-size: 12px;
    color: var(--text-muted);
  }}
  .metric-chip strong {{ color: var(--text-main); font-family: ui-monospace, Consolas, monospace; }}
  .hist-svg {{ width: 100%; height: auto; display: block; }}
  .foot-meta {{
    display: flex;
    flex-wrap: wrap;
    gap: 18px;
    margin-top: 10px;
    font-size: 12px;
    color: var(--text-muted);
    font-family: ui-monospace, Consolas, monospace;
  }}
  .vec-id {{ font-family: ui-monospace, Consolas, monospace; font-size: 11.5px; color: var(--accent-cyan); }}
  footer {{ margin-top: 26px; text-align: center; font-size: 12px; color: var(--text-muted); }}
</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <div>
      <h1>ChaosBench v{_esc(safe_rep.get("tool_version", __version__))} · 本地 HTTP 服务高并发 P99 压测与畸形包混沌实验台</h1>
      <p class="sub">严格隔离沙盒回环演练 (127.0.0.1 高位随机端口 &ge; {_esc(cfg.get("min_sandbox_port", MIN_SANDBOX_PORT))} · 屏蔽 {_esc(cfg.get("protected_ports_count", len(PROTECTED_LIVE_PORTS)))} 个受保护端口 · 测毕即毁 0 残留) · 生成时间 {_esc(safe_rep.get("generated_at_utc"))}</p>
    </div>
    <div>{verdict_badge}</div>
  </header>

  <section class="kpi-grid">
    <div class="kpi">
      <div class="k-label">混沌存活率 (8 大畸形向量)</div>
      <div class="k-val" style="color:#4ade80">{_esc(summary.get("chaos_vectors_passed"))} / {_esc(summary.get("chaos_vectors_total"))} ({float(summary.get("chaos_survival_rate_pct", 0.0)):.1f}%)</div>
    </div>
    <div class="kpi">
      <div class="k-label">轰炸后健康探针 (Health)</div>
      <div class="k-val" style="color:#38bdf8">{"ALL 200 OK" if summary.get("all_post_chaos_health_200") else "DEGRADED"}</div>
    </div>
    <div class="kpi">
      <div class="k-label">沙盒峰值吞吐 (Peak QPS)</div>
      <div class="k-val" style="color:#38bdf8">{float(summary.get("peak_qps", 0.0)):.1f} req/s</div>
    </div>
    <div class="kpi">
      <div class="k-label">最优 P99 尾延迟</div>
      <div class="k-val" style="color:#f59e0b">{float(summary.get("lowest_p99_ms", 0.0)):.2f} ms</div>
    </div>
    <div class="kpi">
      <div class="k-label">残留监听端口 / 线程泄漏</div>
      <div class="k-val" style="color:#4ade80">{len(summary.get("residual_listening_ports") or [])} Ports / {"0 Leaks" if summary.get("zero_thread_leaks") else "Check"}</div>
    </div>
  </section>

  <h2 class="sec-title">1. 微服务沙盒并发吞吐、分位尾延迟与资源增量对比</h2>
  <div class="table-box">
    <table>
      <thead>
        <tr>
          <th>沙盒服务 / 压测端点</th>
          <th>临时端口状态</th>
          <th>总请求 / 并发</th>
          <th>2xx / 错误(超时)</th>
          <th>QPS</th>
          <th>Min (ms)</th>
          <th>P50 (ms)</th>
          <th>P90 (ms)</th>
          <th>P95 (ms)</th>
          <th>P99 (ms)</th>
          <th>P99.9 / Max</th>
          <th>线程 / 句柄 / 内存增量</th>
          <th>轰炸后存活</th>
        </tr>
      </thead>
      <tbody>
        {"".join(comp_rows)}
      </tbody>
    </table>
  </div>

  <h2 class="sec-title">2. 纯内联 SVG 延迟分布直方图与 P50 / P95 / P99 分位标尺</h2>
  <div class="hist-grid">
    {"".join(hist_cards)}
  </div>

  <h2 class="sec-title">3. 8 大原生 Socket 畸形包与协议层混沌故障注入存活矩阵</h2>
  <div class="table-box">
    <table>
      <thead>
        <tr>
          <th style="min-width:250px">混沌攻击向量 (Raw Socket Protocol Fuzz)</th>
          {svc_headers}
        </tr>
      </thead>
      <tbody>
        {"".join(vector_rows)}
      </tbody>
    </table>
  </div>

  <footer>
    ChaosBench Offline Diagnostic Report · Pure Python 3.12 Stdlib · Zero External Assets · Elapsed {_esc(safe_rep.get("elapsed_sec"))}s
  </footer>
</div>
</body>
</html>
"""


def _wrap_single_run_as_suite_report(
    service_name: str,
    sandbox_port: int,
    endpoint: str,
    load_res: dict[str, Any] | None,
    chaos_res: dict[str, Any] | None,
) -> dict[str, Any]:
    """Normalize standalone load-test or chaos-fuzz output so HTML rendering works uniformly."""
    lt = load_res or {
        "total_requests": 0,
        "concurrency": 0,
        "success_2xx": 0,
        "error_count": 0,
        "timeout_count": 0,
        "connections_opened": 0,
        "requests_reused": 0,
        "qps": 0.0,
        "min_ms": 0.0,
        "p50_ms": 0.0,
        "p90_ms": 0.0,
        "p95_ms": 0.0,
        "p99_ms": 0.0,
        "p99_9_ms": 0.0,
        "max_ms": 0.0,
        "status_codes": {},
        "resource_delta": {
            "threads_before": 0,
            "threads_after": 0,
            "thread_delta": 0,
            "handles_before": 0,
            "handles_after": 0,
            "handle_delta": 0,
            "rss_mb_before": 0.0,
            "rss_mb_after": 0.0,
            "rss_delta_mb": 0.0,
            "thread_leak_suspected": False,
        },
        "histogram": build_latency_histogram([]),
    }
    cf = chaos_res or {
        "post_chaos_health": 200,
        "vectors_total": 0,
        "vectors_passed": 0,
        "survival_rate_pct": 100.0,
        "survived": True,
        "vectors": [],
    }
    return redact_obj(
        {
            "schema_version": "chaos-bench.v1",
            "tool_version": __version__,
            "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "elapsed_sec": lt.get("elapsed_sec", 0.0),
            "config": {
                "targets": [service_name],
                "min_sandbox_port": MIN_SANDBOX_PORT,
                "protected_ports_count": len(build_protected_ports()),
            },
            "summary": {
                "services_tested": 1,
                "total_load_requests": lt.get("total_requests", 0),
                "total_2xx_responses": lt.get("success_2xx", 0),
                "chaos_vectors_total": cf.get("vectors_total", 0),
                "chaos_vectors_passed": cf.get("vectors_passed", 0),
                "chaos_survival_rate_pct": cf.get("survival_rate_pct", 100.0),
                "all_services_survived": cf.get("survived", True),
                "all_post_chaos_health_200": cf.get("post_chaos_health") == 200,
                "residual_listening_ports": [],
                "all_ports_released": True,
                "zero_thread_leaks": not lt.get("resource_delta", {}).get("thread_leak_suspected", False),
                "peak_qps": lt.get("qps", 0.0),
                "lowest_p99_ms": lt.get("p99_ms", 0.0),
            },
            "services": [
                {
                    "key": service_name.lower(),
                    "service_name": service_name,
                    "description": "Standalone sandbox target verification",
                    "sandbox_port": sandbox_port,
                    "port_released": not is_port_listening("127.0.0.1", sandbox_port),
                    "bench_endpoint": endpoint,
                    "load_test": lt,
                    "chaos_fuzz": cf,
                    "server_error_telemetry": {"peer_aborts": 0, "handler_exceptions": 0},
                }
            ],
        }
    )


# ---------------------------------------------------------------------------
# 8. Command-Line Interface (load-test | chaos-fuzz | suite-self-bench | check-target)
# ---------------------------------------------------------------------------


def _parse_cli_headers(raw_headers: Sequence[str] | None) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_headers or ():
        if ":" not in item:
            raise ValueError(f"Header must be 'Name: Value', got {item!r}")
        k, v = item.split(":", 1)
        clean_k, clean_v = _validate_http_header_pair(k.strip(), v.strip())
        parsed[clean_k] = clean_v
    return parsed


def _is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path itself is a symbolic link or Windows NTFS reparse point / junction."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse_flag)


def _write_output_file(path_str: str, content: str) -> Path:
    raw_path = Path(path_str)
    out_path = raw_path if raw_path.is_absolute() else (Path(os.path.realpath(os.getcwd())) / raw_path)
    if out_path.suffix.lower() in _FORBIDDEN_OUT_EXTS:
        raise ValueError(f"Refusing to overwrite protected file extension: {out_path.suffix}")
    if os.path.lexists(out_path):
        if _is_reparse_or_symlink(out_path):
            raise ValueError(f"Refusing to write output through symlink or reparse point: {out_path}")
        if out_path.is_dir():
            raise ValueError(f"Output path is an existing directory: {out_path}")
    if os.path.lexists(out_path.parent) and _is_reparse_or_symlink(out_path.parent):
        raise ValueError(f"Refusing to write inside symlink or reparse-point directory: {out_path.parent}")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if _is_reparse_or_symlink(out_path.parent):
        raise ValueError(f"Refusing to write inside symlink or reparse-point directory: {out_path.parent}")

    real_parent = Path(os.path.realpath(str(out_path.parent)))
    canonical_out = real_parent / out_path.name
    if os.path.lexists(canonical_out) and _is_reparse_or_symlink(canonical_out):
        raise ValueError(f"Refusing to write output through symlink or reparse point: {canonical_out}")

    clean_text = _SURROGATE_RE.sub(_REPLACEMENT_CHAR, content) if _SURROGATE_RE.search(content) else content
    payload = clean_text.encode("utf-8", errors="replace")
    tmp_path = real_parent / f".{canonical_out.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        os.replace(tmp_path, canonical_out)
    finally:
        if os.path.lexists(tmp_path):
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return canonical_out


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chaos_bench.py",
        description="Sandbox-only Loopback HTTP P99 Load & Malformed-Packet Chaos Tester",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    def _add_fence_arg(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "--extra-protected-ports",
            default=None,
            help="Comma-separated extra TCP ports appended to the non-removable protected port fence",
        )

    # check-target
    p_chk = sub.add_parser("check-target", help="Validate target against SafetyGate (Exit 2 on violation)")
    p_chk.add_argument("--url", required=True, help="Target sandbox URL (http://127.0.0.1:<port>/path)")
    p_chk.add_argument("--sandbox-port", type=int, default=None, help="Explicit sandbox port lock")
    _add_fence_arg(p_chk)

    # load-test
    p_lt = sub.add_parser("load-test", help="Run high-concurrency P99 tail-latency benchmark against a sandbox URL")
    p_lt.add_argument("--url", required=True, help="Sandbox URL (strictly 127.0.0.1 or localhost high port)")
    p_lt.add_argument("--sandbox-port", type=int, default=None, help="Explicit sandbox port lock")
    _add_fence_arg(p_lt)
    p_lt.add_argument("--method", default="GET", choices=("GET", "POST", "PUT", "DELETE", "HEAD"))
    p_lt.add_argument("--requests", type=int, default=200, help="Total HTTP requests to execute")
    p_lt.add_argument("--concurrency", type=int, default=16, help="Concurrent pooled worker threads")
    p_lt.add_argument("--timeout", type=float, default=3.0, help="Per-request socket timeout in seconds")
    p_lt.add_argument("--header", action="append", dest="headers", default=[], help="Custom header 'K: V'")
    p_lt.add_argument("--body", default=None, help="UTF-8 request body payload for POST/PUT")
    p_lt.add_argument("--no-keep-alive", action="store_true", help="Disable HTTP connection reuse")
    p_lt.add_argument("--warmup", type=int, default=4, help="Untimed warmup requests")
    p_lt.add_argument("--json-out", default=None, help="Optional JSON output file path")
    p_lt.add_argument("--html-out", default=None, help="Optional dark slate-blue HTML report path")

    # chaos-fuzz
    p_cf = sub.add_parser("chaos-fuzz", help="Execute 8 raw-socket malformed-packet & chaos fault-injection vectors")
    p_cf.add_argument("--url", default=None, help="Optional sandbox health URL (overrides --host/--port)")
    p_cf.add_argument("--host", default="127.0.0.1", help="Loopback host (127.0.0.1 or localhost only)")
    p_cf.add_argument("--port", type=int, default=0, help="Sandbox TCP port (>=20000)")
    p_cf.add_argument("--sandbox-port", type=int, default=None, help="Explicit sandbox port lock")
    _add_fence_arg(p_cf)
    p_cf.add_argument("--health-path", default="/health", help="Health probe path (must return 200 post-chaos)")
    p_cf.add_argument("--protected-path", default="/api/stats", help="Token-protected endpoint for auth/CORS tests")
    p_cf.add_argument("--post-path", default="/api/echo", help="POST endpoint for oversized Content-Length test")
    p_cf.add_argument("--auth-header", default="X-Sandbox-Token", help="Token header name for auth storm")
    p_cf.add_argument("--timeout", type=float, default=2.0, help="Socket timeout in seconds")
    p_cf.add_argument("--json-out", default=None, help="Optional JSON output file path")
    p_cf.add_argument("--html-out", default=None, help="Optional dark slate-blue HTML report path")

    # suite-self-bench
    p_sb = sub.add_parser(
        "suite-self-bench",
        help="Launch ephemeral isolated sandboxes, run P99 load + 8-vector chaos, verify 0 residual ports, emit report",
    )
    p_sb.add_argument(
        "--targets",
        default="all",
        help="Comma-separated targets from [reference,sqlite-rest] or 'all'",
    )
    _add_fence_arg(p_sb)
    p_sb.add_argument("--requests", type=int, default=240, help="Load requests per sandbox service")
    p_sb.add_argument("--concurrency", type=int, default=16, help="Concurrent worker threads")
    p_sb.add_argument("--timeout", type=float, default=3.0, help="Per-request timeout in seconds")
    p_sb.add_argument(
        "--html-out",
        default=str(DEFAULT_STATE_DIR / "chaos-report.html"),
        help="Output path for dark slate-blue HTML report",
    )
    p_sb.add_argument(
        "--json-out",
        default=str(DEFAULT_STATE_DIR / "chaos-report.json"),
        help="Output path for redacted JSON report",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stdio()
    parser = build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        extra_ports = parse_port_spec(getattr(args, "extra_protected_ports", None))

        if args.subcommand == "check-target":
            host, port, path = assert_safe_sandbox_target(
                args.url,
                sandbox_port=args.sandbox_port,
                extra_protected_ports=extra_ports,
            )
            print(
                json.dumps(
                    {"ok": True, "host": host, "port": port, "path": path},
                    ensure_ascii=False,
                )
            )
            return EXIT_OK

        if args.subcommand == "load-test":
            hdrs = _parse_cli_headers(args.headers)
            res = run_load_test(
                args.url,
                sandbox_port=args.sandbox_port,
                extra_protected_ports=extra_ports,
                method=args.method,
                total_requests=args.requests,
                concurrency=args.concurrency,
                timeout=args.timeout,
                headers=hdrs,
                body=args.body,
                keep_alive=not args.no_keep_alive,
                warmup_requests=args.warmup,
            )
            safe_res = redact_obj(res)
            if args.json_out:
                _write_output_file(args.json_out, json.dumps(safe_res, ensure_ascii=False, indent=2))
            if args.html_out:
                wrapped = _wrap_single_run_as_suite_report(
                    "LoadTestTarget", res["port"], f"{res['method']} {res['path']}", res, None
                )
                _write_output_file(args.html_out, render_html_report(wrapped))
            print(json.dumps(safe_res, ensure_ascii=False, indent=2))
            return EXIT_OK if res["error_count"] == 0 else EXIT_FAILURE

        if args.subcommand == "chaos-fuzz":
            res = run_chaos_fuzz(
                args.host,
                args.port,
                url=args.url,
                sandbox_port=args.sandbox_port,
                extra_protected_ports=extra_ports,
                health_path=args.health_path,
                protected_path=args.protected_path,
                post_path=args.post_path,
                auth_header_name=args.auth_header,
                timeout=args.timeout,
            )
            safe_res = redact_obj(res)
            if args.json_out:
                _write_output_file(args.json_out, json.dumps(safe_res, ensure_ascii=False, indent=2))
            if args.html_out:
                wrapped = _wrap_single_run_as_suite_report(
                    "ChaosFuzzTarget", res["port"], f"CHAOS {res['health_path']}", None, res
                )
                _write_output_file(args.html_out, render_html_report(wrapped))
            print(json.dumps(safe_res, ensure_ascii=False, indent=2))
            return EXIT_OK if res["survived"] else EXIT_FAILURE

        if args.subcommand == "suite-self-bench":
            report = run_suite_self_bench(
                targets=args.targets,
                total_requests=args.requests,
                concurrency=args.concurrency,
                timeout=args.timeout,
                extra_protected_ports=extra_ports,
            )
            html_path = _write_output_file(args.html_out, render_html_report(report))
            json_path = _write_output_file(
                args.json_out, json.dumps(report, ensure_ascii=False, indent=2)
            )
            summary_out = {
                "ok": bool(
                    report["summary"]["all_services_survived"]
                    and report["summary"]["all_ports_released"]
                ),
                "html_report": redact_text(str(html_path)),
                "json_report": redact_text(str(json_path)),
                "summary": report["summary"],
                "per_service": [
                    {
                        "service": s["service_name"],
                        "sandbox_port": s["sandbox_port"],
                        "port_released": s["port_released"],
                        "qps": s["load_test"]["qps"],
                        "p50_ms": s["load_test"]["p50_ms"],
                        "p95_ms": s["load_test"]["p95_ms"],
                        "p99_ms": s["load_test"]["p99_ms"],
                        "chaos_passed": f"{s['chaos_fuzz']['vectors_passed']}/{s['chaos_fuzz']['vectors_total']}",
                        "post_chaos_health": s["chaos_fuzz"]["post_chaos_health"],
                    }
                    for s in report["services"]
                ],
            }
            print(json.dumps(summary_out, ensure_ascii=False, indent=2))
            return EXIT_OK if summary_out["ok"] else EXIT_FAILURE

        return EXIT_FAILURE
    except SafetyGateError as exc:
        err_payload = {
            "ok": False,
            "error_type": "SafetyGateError",
            "exit_code": EXIT_SAFETY_GATE,
            "message": redact_text(str(exc)),
        }
        print(json.dumps(err_payload, ensure_ascii=False), file=sys.stderr)
        return EXIT_SAFETY_GATE


if __name__ == "__main__":
    raise SystemExit(main())
