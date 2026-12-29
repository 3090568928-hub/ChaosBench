# 本地 HTTP 服务安全红线压测与混沌测试仪（ChaosBench）

**纯 Python 3.12 标准库 · 零外部依赖 · 可配置端口安全围栏 · Keep-Alive P99 压测 · 8 路原始 Socket 畸形包混沌模糊测试**

[![CI](https://github.com/3090568928-hub/ChaosBench/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/ChaosBench/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)

仓库地址：<https://github.com/3090568928-hub/ChaosBench>

---

## 核心能力

- **硬安全围栏（`SafetyGateError` · 退出码 `2` · 零字节漏出）**：
  - 严格锁定 IPv4 回环地址（仅允许 `127.0.0.1` / `localhost` 并在拨号层钉死 `127.0.0.1`，杜绝 `localhost` 漂移至 IPv6 `[::1]` 造成双栈分流，严禁任何外网/局域网/数字 IP/伪装 Host/非 `http://` 协议）。
  - 内置不可撤销的受保护端口围栏（`PROTECTED_LIVE_PORTS` 覆盖常见本地服务、代理、RPC、推理与系统端口），并支持通过 `--extra-protected-ports` 或环境变量 `CHAOS_BENCH_PROTECTED_PORTS` **只增不减**地追加自定义保护端口。
  - 默认强制要求高位临时端口（`>= 20000`），违规目标在分配任何 Socket 之前即刻拦截，确保 **0 字节发出**。
- **高并发 Keep-Alive P99 尾延迟压测（`load-test`）**：多线程连接池压测，内置精确线性插值（R-7）`Min / Mean / P50 / P90 / P95 / P99 / P99.9 / Max` 分位统计、长尾自适应直方图，以及 Windows（`kernel32`）/ Linux（`/proc/self`）线程、句柄/FD 与 RSS 内存泄漏增量监控。
- **8 路原始 TCP Socket 畸形包混沌模糊测试（`chaos-fuzz`）**：
  1. 超长请求行（`>64 KB` 垃圾 URI）
  2. 非法二进制乱码请求头与损坏 HTTP 帧
  3. 截断半包（半截 Headers 直接 `FIN` / 硬 `RST` 断连）
  4. 声明超大 `Content-Length`（100 MiB）不发体 + 并发健康探针防死锁验证
  5. 路径穿越（明文 `../../` 与双重 URL 编码 `%252e%252e%252f`）
  6. 跨站 `Origin` CSRF + 伪造 `Host: evil.example` DNS Rebinding
  7. 并发缺令牌 / 错令牌 / 非 ASCII 令牌风暴（零鉴权穿透、零 5xx 崩溃）
  8. 混沌轰炸后即时健康与鉴权存活探针（`HTTP 200`）
- **隔离沙盒自测靶场与深蓝灰离线 SVG 报告（`suite-self-bench`）**：内置全加固 Keep-Alive 与 SQLite WAL REST 临时沙盒，测毕立即销毁并复核 `0` 残留监听端口，生成纯离线深蓝灰（`#0f172a` / `#162033`）内联 SVG 分位标尺报告（零外链、自动脱敏、防 XSS）。
- **红队加固防线**：拦截控制字符/CRLF 注入与伪造 `Host` 头，拒绝覆写敏感后缀文件与符号链接/NTFS 重解析点目录，自动清洗孤立 UTF-16 代理项，`sys.dont_write_bytecode = True` 不留 `.pyc`。

## 安全围栏与混沌压测流程

```mermaid
flowchart LR
    A["目标 URL / 端口"] --> B["SafetyGate 安全围栏<br/>IPv4 127.0.0.1 + 保护端口集"]
    B -->|违规 / 受保护端口| C["立即抛出 SafetyGateError<br/>Exit 2 · 0 字节发出"]
    B -->|通过校验| D["Keep-Alive 并发压测<br/>P50/P95/P99 + 泄漏监测"]
    B -->|通过校验| E["8 路 Raw Socket 混沌轰炸<br/>畸形帧 / 半包 / 穿越 / Rebinding"]
    D --> F["深蓝灰离线 SVG HTML<br/>与脱敏 JSON 报告"]
    E --> F
```

## 快速上手

```bash
# 查看版本与帮助（零外部依赖，直接运行）
python -B chaos_bench.py --version
python -B chaos_bench.py --help

# 1. 安全围栏校验（受保护端口返回 Exit 2，零字节发出）
python -B chaos_bench.py check-target --url http://127.0.0.1:25000/health
python -B chaos_bench.py check-target --url http://127.0.0.1:25000/health --extra-protected-ports 25000,25001

# 2. 运行内置隔离沙盒演练（测毕自动销毁并核验 0 残留监听端口）
python -B chaos_bench.py suite-self-bench --requests 200 --concurrency 16 --html-out ./state/chaos-report.html --json-out ./state/chaos-report.json

# 3. 对自定义回环沙盒服务执行 P99 压测
python -B chaos_bench.py load-test --url http://127.0.0.1:28080/health --requests 300 --concurrency 16

# 4. 对自定义回环沙盒服务执行 8 路原始 Socket 混沌测试
python -B chaos_bench.py chaos-fuzz --host 127.0.0.1 --port 28080 --health-path /health --protected-path /api/stats
```

## 离线测试

```bash
python -B -m unittest discover -s tests -v
```

<details>
<summary>English Documentation</summary>

### ChaosBench — Sandbox-Only Loopback HTTP P99 Load & Malformed-Packet Chaos Tester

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
- **Quick Start**: `python -B chaos_bench.py suite-self-bench --requests 200 --concurrency 16`
- **Tests**: `python -B -m unittest discover -s tests -v`
- **License**: MIT.

</details>

## License

[MIT](LICENSE)
