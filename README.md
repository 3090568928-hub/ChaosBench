# 本地 HTTP 安全围栏压测与混沌测试仪（ChaosBench）

> 纯标准库、零字节越界围栏保护的回环 P99 压测与 8 路畸形包混沌测试工具。

[![CI](https://github.com/3090568928-hub/ChaosBench/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/ChaosBench/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 核心能力

- **硬安全围栏（`SafetyGateError`，退出码 `2`）**：严格限定 IPv4 `127.0.0.1` 回环明文 `http://`（防止 `localhost` 漂移至 `[::1]`），内置不可撤销的 `PROTECTED_LIVE_PORTS` 保护端口集并支持只增不减扩展，默认仅放行 `>= 20000` 高位临时端口，违规时在创建 Socket 前即刻拦截。
- **Keep-Alive P99 并发压测（`load-test`）**：多线程连接池统计 R-7 精确线性插值 `Min / Mean / P50 / P90 / P95 / P99 / P99.9 / Max` 与自适应直方图，同步采集 Windows/Linux 线程、句柄/FD 与 RSS 增量。
- **8 路原始 Socket 畸形包混沌测试（`chaos-fuzz`）**：覆盖 `>64 KB` 超长请求行、损坏二进制帧、半包 `FIN`/`RST`、100 MiB `Content-Length` 悬挂探测、双重编码路径穿越、CSRF 与 `Host` DNS Rebinding、并发非法令牌风暴及事后存活探针。
- **隔离自测靶场与离线报告（`suite-self-bench`）**：内置临时 SQLite WAL REST 沙盒，测毕立即销毁并核验 `0` 残留端口，输出深蓝灰内联 SVG HTML 与脱敏 JSON 报告。

## 快速开始

纯 Python 3.12+ 标准库，零外部依赖：

```bash
# 查看版本与帮助
python -B chaos_bench.py --version
python -B chaos_bench.py --help

# 1. 目标安全围栏校验（受保护端口返回退出码 2，0 字节发出）
python -B chaos_bench.py check-target --url http://127.0.0.1:25000/health --extra-protected-ports 25000,25001

# 2. 运行内置隔离沙盒全量压测与混沌演练
python -B chaos_bench.py suite-self-bench --requests 200 --concurrency 16 \
  --html-out ./state/chaos-report.html --json-out ./state/chaos-report.json

# 3. 对自定义回环沙盒执行 P99 压测与 8 路混沌测试
python -B chaos_bench.py load-test --url http://127.0.0.1:28080/health --requests 300 --concurrency 16
python -B chaos_bench.py chaos-fuzz --host 127.0.0.1 --port 28080 --health-path /health --protected-path /api/stats
```

## 设计原则与安全边界

- **零字节越界**：任何非回环地址、非 `http://` 协议、伪装 `Host` 或受保护端口均在分配 Socket 前被拦截。
- **输入与文件写入加固**：拦截 CRLF / 控制字符注入，拒绝覆写敏感后缀文件及符号链接/NTFS 重解析点目录，自动清洗孤立 UTF-16 代理项。
- **离线报告与测试**：HTML 报告无外网 CDN、无纯黑底并转义全部动态内容；运行 `python -B -m unittest discover -s tests -v` 执行离线单测。

---

<details>
<summary>English Documentation</summary>

# ChaosBench

**Sandbox-Only Loopback HTTP P99 Load & Malformed-Packet Chaos Tester**

Repository: <https://github.com/3090568928-hub/ChaosBench>

## Safety Fence & Chaos Flow

```mermaid
flowchart LR
    A["Target URL / Port"] --> B["SafetyGate\nIPv4 127.0.0.1 + Protected Ports"]
    B -->|Policy Violation| C["SafetyGateError\nExit 2 · 0 Bytes Sent"]
    B -->|Allowed| D["Keep-Alive Load Bench\nP50/P95/P99 + Leak Deltas"]
    B -->|Allowed| E["8-Vector Raw-Socket Fuzz\nMalformed / Half-Close / Traversal / Rebinding"]
    D --> F["Offline Slate-Blue SVG HTML\n& Redacted JSON Report"]
    E --> F
```

## Key Features

- **Zero Dependencies**: Pure Python 3.12+ standard library (`dependencies = []`, `sys.dont_write_bytecode = True`), cross-platform across Linux and Windows.
- **Zero-Byte Safety Fence (`SafetyGateError`, Exit Code `2`)**:
  - Strictly allows `127.0.0.1` or `localhost` over plain `http://` and pins actual socket dialing to IPv4 `127.0.0.1` so `localhost` cannot split onto an IPv6 `[::1]` listener.
  - Hard-blocks a built-in non-removable protected port set (`PROTECTED_LIVE_PORTS`) plus additive custom ports via `--extra-protected-ports`, `CHAOS_BENCH_PROTECTED_PORTS`, or `extra_protected_ports`.
  - Requires ephemeral high ports (`>= 20000`) unless explicitly locked via `--sandbox-port`, guaranteeing zero bytes transmitted on any policy violation.
- **High-Concurrency Keep-Alive Load Bench (`load-test`)**: Connection-pooled worker threads measuring exact R-7 interpolated `P50 / P90 / P95 / P99 / P99.9` latencies, tail-aware histograms, and thread/handle/RSS resource leak deltas.
- **8-Vector Raw-Socket Chaos Suite (`chaos-fuzz`)**:
  1. Oversized `>64 KB` URI request line
  2. Corrupt binary headers & invalid HTTP frames
  3. Truncated mid-header `FIN` & hard `RST` aborts
  4. Declared `100 MiB` `Content-Length` stall + concurrent liveness probe
  5. Literal & double-encoded path traversal (`%252e%252e%252f`)
  6. Cross-origin CSRF & spoofed `Host` DNS rebinding
  7. Concurrent missing/wrong/non-ASCII auth-token storm
  8. Immediate post-chaos health & authenticated liveness probe
- **Red-Team Hardening & Reporting**: Blocks CRLF/control-character header/path injection, spoofed `Host` headers, protected output extensions, and symlink/NTFS reparse-point writes; scrubs unpaired UTF-16 surrogates; generates self-contained deep slate-blue (`#0f172a` / `#162033`) inline-SVG HTML reports with secret/path redaction and XSS escaping.

## Quick Start

```bash
python -B chaos_bench.py suite-self-bench --requests 200 --concurrency 16
python -B -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)

</details>
