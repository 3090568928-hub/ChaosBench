# 本地 HTTP 安全围栏压测与混沌测试仪（ChaosBench）

> 纯 Python 3.12+ 标准库实现、零字节越界围栏保护的回环 HTTP/1.1 P99 尾延迟压测与 8 路原生 Socket 畸形包混沌测试工具。

[![CI](https://github.com/3090568928-hub/ChaosBench/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/ChaosBench/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-38bdf8)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.12%2B%20stdlib-22c55e)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 项目定位与核心价值

本地 HTTP 微服务、REST 状态网关与推理侧车在交付前，需要同时验证两类工程指标：一是高并发 `HTTP/1.1 Keep-Alive` 连接复用下的 `P99 / P99.9` 尾延迟与线程、句柄、内存增量；二是面对超长请求行、损坏二进制头、半包 `FIN`/`RST` 断连、超大 `Content-Length` 空体悬挂、双重编码路径穿越与 `Host` DNS Rebinding 时的协议层存活能力。通用压测或模糊测试工具缺乏针对本机在线服务端口的硬隔离机制，一旦参数误指宿主机常驻服务或外部地址，极易造成在线业务中断或状态污染。

`ChaosBench` 以单文件纯 Python 3.12+ 标准库（`dependencies = []`，默认启用 `sys.dont_write_bytecode = True`）构建闭环测试引擎：在创建任何底层 Socket 之前强制执行不可绕过的安全围栏校验（`SafetyGateError`，退出码 `2`，确保违规目标 **0 字节发出**），将测试流量严格钉死在 IPv4 `127.0.0.1` 高位临时沙盒端口，支持一键拉起内置双隔离靶场并在测试结束后校验 `0` 残留监听端口，最终导出全域脱敏的 JSON 数据与零外网依赖的深蓝灰内联 SVG HTML 诊断报告。

### 目录导航

- [系统架构与数据流](#系统架构与数据流)
- [核心功能与测试机制](#核心功能与测试机制)
  - [零字节安全围栏与保护端口集](#1-零字节安全围栏与保护端口集)
  - [Keep-Alive 并发压测与资源遥测](#2-keep-alive-并发压测与资源遥测)
  - [8 路原生 Socket 畸形包混沌向量](#3-8-路原生-socket-畸形包混沌向量)
  - [内置隔离自测靶场](#4-内置隔离自测靶场)
- [安装与完整 CLI 速查手册](#安装与完整-cli-速查手册)
- [设计原则与安全边界](#设计原则与安全边界)
- [目录结构、离线单测与常见问题排障](#目录结构离线单测与常见问题排障)
- [开源协议与 English Documentation](#开源协议)

---

## 系统架构与数据流

```mermaid
flowchart LR
    CLI["CLI / Python API (4 Subcommands)"] --> Gate["SafetyGate (IPv4 127.0.0.1 + 46 Protected Ports)"]
    Gate -->|"Policy Violation"| Block["SafetyGateError (Exit Code 2 / 0 Bytes Sent)"]
    Gate -->|"Authorized Sandbox (>= 20000 or --sandbox-port)"| Sbx["Ephemeral Sandboxes (ReferenceHardened / SqliteRestSandbox)"]
    Gate -->|"Authorized Sandbox"| Load["Keep-Alive Load Engine (R-7 P50..P99.9 + Resource Deltas)"]
    Gate -->|"Authorized Sandbox"| Fuzz["8-Vector Raw-Socket Fuzzer (Malformed / FIN-RST / Traversal / Auth)"]
    Sbx --> Load
    Sbx --> Fuzz
    Load --> Redact["Redactor & Safe Atomic Writer (No Symlink / Reparse)"]
    Fuzz --> Redact
    Redact --> Out["chaos-bench.v1 JSON + Offline Slate-Blue SVG HTML"]
```

---

## 核心功能与测试机制

### 1. 零字节安全围栏与保护端口集

所有子命令及底层发包函数（`run_load_test`、`run_chaos_fuzz`、`_raw_tcp_send_recv`、`_quick_health_probe`）在分配 `socket.socket` 或 `HTTPConnection` 前均强制调用 `assert_safe_sandbox_target`：

| 围栏维度 | 强制校验规则 | 拦截行为 |
| :--- | :--- | :--- |
| **协议与主机名** | 仅允许明文 `http://` 且主机名精确为 `127.0.0.1` 或 `localhost`（忽略大小写）；拒绝 `https://`、`ws://`、外部域名、RFC1918 私有网段、`0.0.0.0`、`127.0.0.2`、整数/八进制/十六进制变形 IP、末尾点 `localhost.`、IPv6 `[::1]` 及 `user:pass@host` 语法 | 抛出 `SafetyGateError`，进程返回退出码 `2`，0 字节发出 |
| **IPv4 拨号钉死** | 即便目标 URL 主机名为 `localhost`，底层 TCP 连接仍强制拨号至 IPv4 `127.0.0.1`，防止双栈系统将流量漂移至 IPv6 `[::1]` 上的其他监听进程；压测引擎绝不自动跟随 `3xx` 重定向 | 阻断双栈端口分裂与重定向越界 |
| **46 个内置保护端口** | 内置 `PROTECTED_LIVE_PORTS` 不可撤销集合（共 **46** 个端口），支持通过 `CHAOS_BENCH_PROTECTED_PORTS`、`--extra-protected-ports` 或 API `extra_protected_ports` 只增不减追加；即使显式传入 `--sandbox-port` 亦不可覆盖保护端口 | 命中任意保护端口立即返回退出码 `2` |
| **高位端口门槛** | 端口必须显式指定在 `[1024, 65535]`；默认要求目标端口 `>= 20000`（自动分配范围 `[20000, 60000]`，Windows 下启用 `SO_EXCLUSIVEADDRUSE` 探测）；测试 `[1024, 19999]` 内的非保护沙盒端口时，必须显式传入 `--sandbox-port <PORT>` 且与目标端口 1:1 一致 | 拒绝隐式默认端口、特权端口与未锁定低位端口 |

`PROTECTED_LIVE_PORTS`（46 个内置硬屏蔽端口）按职责分为两类：
- **本地 HTTP 服务、桥接器、控制面板与混合代理端口（13 个）**：`8790, 8792, 8793, 8795, 8796, 8797, 8798, 8799, 8801, 8803, 8804, 9090, 18080`
- **系统特权、远程管理、RPC、代理客户端与推理运行时端口（33 个）**：`22, 80, 135, 139, 443, 445, 3389, 5040, 5283, 5357, 5985, 5986, 6768, 6799, 6800, 7680, 7890, 7891, 8188, 8791, 8794, 8800, 8802, 8805, 8806, 8807, 8808, 10808, 10809, 13508, 18088, 34010, 47001`

### 2. Keep-Alive 并发压测与资源遥测

`load-test` 通过 `threading.Barrier` 对齐多线程起跑时刻，先执行不计时的 `warmup` 预热请求，随后在各工作线程内复用 `HTTP/1.1 Keep-Alive` 连接（遇到服务端主动关闭的陈旧连接时执行单次干净重连，并精确计量 `connections_opened` 与 `requests_reused`）：

- **R-7 连续线性插值分位数**：采用与 NumPy 默认一致的 R-7 标准（`pos = (pct / 100.0) * (n - 1)`，在相邻样本间做精确线性插值），计算 `min / mean / stdev / p50 / p90 / p95 / p99 / p99_9 / max`（单位 ms）与吞吐率 `qps`。
- **抗毛刺自适应直方图**：默认划分 16 个延迟分桶，以 `P99` / `P99.9` 动态计算主分布上限并将极端 GC 毛刺归入尾部溢出桶（`is_overflow` / `overflow_count`），避免单个离群值将 99% 正常样本挤压至首桶。
- **跨平台资源泄漏增量**：压测前后执行 `gc.collect()` 并采集进程级指标——Windows 下通过 `ctypes` 调用 `kernel32.GetProcessHandleCount` 与 `K32GetProcessMemoryInfo` 读取句柄数、RSS（`WorkingSetSize`）与私有内存（`PrivateUsage`）；Linux / POSIX 下读取 `/proc/self/fd` 与 `/proc/self/status`（`VmRSS` / `VmData`）。当 `thread_delta > max(2, concurrency // 2)` 或 `handle_delta > 40`（且初始句柄数 `> 0`）时，自动标记 `thread_leak_suspected` / `handle_leak_suspected`。

### 3. 8 路原生 Socket 畸形包混沌向量

`chaos-fuzz` 绕过高级 HTTP 客户端容错封装，通过原生 TCP Socket 直接注入 8 类协议层畸形载荷与并发安全冲击：

| 向量 ID | 注入载荷与协议层故障机制 | 存活判定标准（`passed == True`） |
| :--- | :--- | :--- |
| `01_oversized_request_line` | 发送 `>64 KB` 超长垃圾请求行（`68,000` 字节路径 + `4,096` 字节查询参数） | 返回 `4xx`（如 `414`）或服务端主动断连（`eof_closed` / `ConnectionResetError`），零 `2xx`、零 `5xx` |
| `02_malformed_binary_headers` | 注入含 `\x00`/`\xff`/`\xfe` 字节与缺失冒号的损坏请求头，以及伪 PNG 二进制裸帧 | 两次探测均无 `5xx` 崩溃，且二进制裸帧被 `4xx` 拒绝或直接断连 |
| `03_truncated_half_packet_rst_fin` | 连续注入 4 次半截请求头 `SHUT_WR` (`FIN`) 与 4 次 `SO_LINGER(1,0)` 强制 `RST` 断连 | 紧随其后的即时 `health_path` 探针正常返回 HTTP `200` |
| `04_oversized_clen_no_body` | 发送 `Content-Length: 104857600` (100 MiB) 空体 `POST`；另开声明 `16384` 字节的半截悬挂连接并并发探测健康接口 | 100 MiB 空体请求返回 `4xx` 或断连（无 `5xx`），悬挂期间并发健康探针返回 HTTP `200`（无全局阻塞） |
| `05_path_traversal_double_encode` | 探测 `/../../etc/passwd`、`/assets/../../chaos_bench.py`、`/%2e%2e/.../win.ini` 与双重编码 `/%252e%252e%252f...` | 4 组探测零 `2xx`、响应体零敏感特征串回显、零 `5xx` |
| `06_cors_dns_rebinding` | 携带 `Host: evil.example`、`Origin: http://evil.example`、`Sec-Fetch-Site: cross-site` 请求受保护接口、`OPTIONS` 与健康接口 | `Access-Control-Allow-Origin` 未暴露 `*` 或 `http://evil.example`，受保护接口无 `2xx`，全链路无 `5xx`（允许 `501`） |
| `07_auth_storm_missing_wrong_token` | 12 线程并发发送 36 次非法凭证冲击（缺省、空串、短错码、32 位零、SQL 注入串、`\xff\xfe` 非 ASCII 字节） | `2xx` 鉴权穿透数为 `0`、`5xx` 崩溃数为 `0`，36 次请求全部返回 `4xx` 或安全断连 |
| `08_post_chaos_health_probe` | 前 7 轮轰炸结束后立即向 `health_path`（及携带有效令牌的受保护接口）发起存活校验 | 健康探针（与有效令牌探针）即时返回 HTTP `200` |

### 4. 内置隔离自测靶场

`suite-self-bench` 在系统 `TEMP` 独立临时目录（前缀 `chaos_bench_sbx_`）中按需拉起两个内置靶标服务，依次执行 `load-test` 与 `chaos-fuzz`：
- `reference`（`ReferenceHardened`）：多线程 `HTTP/1.1 Keep-Alive` 内存基准服务，内置 L7 `Host`/`Origin`/`Sec-Fetch-Site` `403` 防护、双重 URL 解码穿越拦截、`hmac.compare_digest` 恒时鉴权与 64 KiB 请求体上限。
- `sqlite-rest`（`SqliteRestSandbox`）：挂载临时目录 SQLite `WAL` 模式数据库的 REST 服务（含互斥锁条件查询 `GET /api/items?tag=bench` 与 32 KiB JSON `POST` 校验），用于评估带磁盘 I/O 与锁竞争场景下的 P99 尾延迟与混沌恢复能力。
- 上下文退出时自动逆序执行 `shutdown()`、`server_close()` 与临时目录清理，并调用 `verify_port_closed` 轮询确认端口彻底释放（`residual_listening_ports == []`）。

---

## 安装与完整 CLI 速查手册

运行环境仅需 **Python >= 3.12** 标准库，无需安装任何第三方包。可直接通过 `python -B chaos_bench.py` 调用，或在本地执行 `python -m pip install -e .` 注册 `chaosbench` 命令行入口。

### 子命令与参数总表

| 子命令 | 参数 | 类型 / 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| *(全局)* | `--version` | 标志 | 输出版本号（`chaos_bench.py 1.0.0`）并退出 |
| `check-target` | `--url` | `str`（必填） | 待校验的沙盒 URL（如 `http://127.0.0.1:25000/health`） |
| `check-target` | `--sandbox-port` | `int` / `None` | 显式沙盒端口一对一锁定（测试 `[1024, 19999]` 非保护端口时必填） |
| `check-target` | `--extra-protected-ports` | `str` / `None` | 逗号/分号分隔的额外保护端口列表，只增不减并入保护围栏 |
| `load-test` | `--url` | `str`（必填） | 压测目标沙盒 URL（仅限 `127.0.0.1` 或 `localhost`） |
| `load-test` | `--method` | `str` / `GET` | HTTP 方法，可选 `GET`、`POST`、`PUT`、`DELETE`、`HEAD` |
| `load-test` | `--requests` | `int` / `200` | 正式计时的总请求数 |
| `load-test` | `--concurrency` | `int` / `16` | 并发连接池工作线程数 |
| `load-test` | `--timeout` | `float` / `3.0` | 单请求 Socket 超时秒数 |
| `load-test` | `--header` | `list[str]` / `[]` | 自定义请求头 `'Name: Value'`（可重复指定，拦截 CRLF 与伪造 `Host`） |
| `load-test` | `--body` | `str` / `None` | `POST` / `PUT` 请求的 UTF-8 载荷字符串 |
| `load-test` | `--no-keep-alive` | `bool` / `False` | 禁用 `HTTP/1.1` 连接复用，改为逐请求短连接 |
| `load-test` | `--warmup` | `int` / `4` | 正式计时前的预热请求次数 |
| `load-test` | `--sandbox-port` / `--extra-protected-ports` | 同 `check-target` | 显式端口锁定与额外保护端口扩展 |
| `load-test` | `--json-out` / `--html-out` | `str` / `None` | 可选的脱敏 JSON 报告路径与深蓝灰离线 HTML 报告路径 |
| `chaos-fuzz` | `--url` | `str` / `None` | 可选沙盒健康检查 URL（指定后覆盖 `--host` / `--port`） |
| `chaos-fuzz` | `--host` / `--port` | `127.0.0.1` / `0` | 回环主机名与沙盒 TCP 端口（未传 `--url` 时端口需 `>= 20000` 或匹配 `--sandbox-port`） |
| `chaos-fuzz` | `--health-path` | `str` / `/health` | 混沌前后及半包/悬挂期间的健康探针路径 |
| `chaos-fuzz` | `--protected-path` | `str` / `/api/stats` | 用于 CORS / DNS Rebinding 与并发鉴权风暴测试的受保护路径 |
| `chaos-fuzz` | `--post-path` | `str` / `/api/echo` | 用于半包断连与 100 MiB `Content-Length` 空体测试的 `POST` 路径 |
| `chaos-fuzz` | `--auth-header` | `str` / `X-Sandbox-Token` | 并发鉴权风暴使用的认证请求头字段名 |
| `chaos-fuzz` | `--timeout` | `float` / `2.0` | 原生 Socket 读写超时秒数 |
| `chaos-fuzz` | `--sandbox-port` / `--extra-protected-ports` | 同 `check-target` | 显式端口锁定与额外保护端口扩展 |
| `chaos-fuzz` | `--json-out` / `--html-out` | `str` / `None` | 可选的脱敏 JSON 报告路径与深蓝灰离线 HTML 报告路径 |
| `suite-self-bench` | `--targets` | `str` / `all` | 自测沙盒目标：`reference`、`sqlite-rest` 或 `all`（逗号分隔） |
| `suite-self-bench` | `--requests` / `--concurrency` | `240` / `16` | 每个内置沙盒执行的压测总请求数与并发线程数 |
| `suite-self-bench` | `--timeout` | `float` / `3.0` | 单请求超时秒数（混沌阶段取 `min(timeout, 2.0)`） |
| `suite-self-bench` | `--extra-protected-ports` | `str` / `None` | 额外追加屏蔽的 TCP 端口列表 |
| `suite-self-bench` | `--html-out` | `./state/chaos-report.html` | 深蓝灰内联 SVG HTML 综合报告输出路径 |
| `suite-self-bench` | `--json-out` | `./state/chaos-report.json` | 脱敏 JSON 综合报告输出路径 |

### 环境变量与退出码

| 名称 / 退出码 | 类别 | 作用与触发条件 |
| :--- | :--- | :--- |
| `CHAOS_BENCH_PROTECTED_PORTS` | 环境变量 | 逗号、分号或空白分隔的附加受保护端口列表（如 `25001,25002`），只增不减合并至 `PROTECTED_LIVE_PORTS` |
| `PYTHONUTF8=1` | 环境变量 | 强制 Python 标准流与文件读写使用 UTF-8 编码（程序启动时亦会自动 `reconfigure` 标准流） |
| `PYTHONDONTWRITEBYTECODE=1` | 环境变量 | 配合 `-B` 与源码内置 `sys.dont_write_bytecode = True`，保证零 `.pyc` 生成 |
| `0` (`EXIT_OK`) | 退出码 | 目标通过围栏校验、`load-test` 错误数为 `0`、`chaos-fuzz` 8 项向量全存活，且内置沙盒端口 `100%` 释放 |
| `1` (`EXIT_FAILURE`) | 退出码 | `load-test` 出现非 `2xx`/超时/传输错误、`chaos-fuzz` 任一向量未通过，或沙盒存在残留监听端口 |
| `2` (`EXIT_SAFETY_GATE`) | 退出码 | 触发 `SafetyGateError`（非回环主机、受保护端口、非法协议或 CRLF 注入），**0 字节发出**并向 `stderr` 输出错误 JSON |

### 多场景实战命令与输出示例

```bash
# 1. 校验目标 URL 是否符合安全围栏（命中自定义保护端口 25000 时返回退出码 2）
python -B chaos_bench.py check-target --url http://127.0.0.1:25000/health --extra-protected-ports 25000,25001

# 2. 一键拉起内置双沙盒（ReferenceHardened + SqliteRestSandbox）执行全套压测与 8 路混沌演练
python -B chaos_bench.py suite-self-bench --targets all --requests 240 --concurrency 16 \
  --html-out ./state/chaos-report.html --json-out ./state/chaos-report.json

# 3. 对本机高位沙盒服务执行带自定义鉴权头的 Keep-Alive P99 压测
python -B chaos_bench.py load-test --url http://127.0.0.1:28080/api/items \
  --requests 500 --concurrency 16 --header "X-API-Token: demo-sandbox-flag" \
  --json-out ./state/load.json --html-out ./state/load.html

# 4. 对显式锁定的低位非保护沙盒端口（如 15432）执行 8 路畸形包混沌测试
python -B chaos_bench.py chaos-fuzz --host 127.0.0.1 --port 15432 --sandbox-port 15432 \
  --health-path /health --protected-path /api/stats --post-path /api/echo
```

`suite-self-bench` 生成的 JSON 报告遵循 `schema_version: "chaos-bench.v1"`，控制台标准输出摘要结构如下：

```json
{
  "ok": true,
  "html_report": "[USER_HOME]/ChaosBench/state/chaos-report.html",
  "json_report": "[USER_HOME]/ChaosBench/state/chaos-report.json",
  "summary": {
    "services_tested": 2,
    "total_load_requests": 480,
    "total_2xx_responses": 480,
    "chaos_vectors_total": 16,
    "chaos_vectors_passed": 16,
    "chaos_survival_rate_pct": 100.0,
    "all_services_survived": true,
    "all_post_chaos_health_200": true,
    "residual_listening_ports": [],
    "all_ports_released": true,
    "zero_thread_leaks": true
  }
}
```

---

## 设计原则与安全边界

- **输入注入拦截**：对所有自定义 HTTP 请求路径与请求头执行 RFC-9110 字段名校验与控制字符过滤，严禁 `\r`、`\n`、`\x00` 注入及伪造非回环 `Host` 头。
- **防符号链接与原子落盘**：`_write_output_file` 禁止覆写 `.py`、`.pyc`、`.pyo`、`.exe`、`.dll`、`.bat`、`.cmd`、`.ps1`、`.vbs`、`.db`、`.sqlite`、`.sqlite3` 等 12 类可执行或数据库后缀；通过 `os.lstat` 与 `FILE_ATTRIBUTE_REPARSE_POINT` 拒绝向符号链接或 Windows NTFS 目录联接点（Junction）写入；落盘前自动将孤立 UTF-16 代理项替换为 `U+FFFD`，并以 `O_CREAT | O_EXCL` 临时文件配合 `os.replace` 原子提交。
- **全域输出脱敏与深蓝灰离线 HTML**：持久化与渲染前递归脱敏 `Authorization` / `Bearer` / `X-*-Token`、`sk-*`、`gh[pousr]_*`、`AIza*`、28–64 位裸十六进制密钥（保留 `*sha256` 校验字段）、邮箱地址及本地用户主目录/临时沙盒路径（替换为 `[USER_HOME]` / `[TEMP_SANDBOX]`）。离线 HTML 采用 `#0f172a` 画布与 `#162033` 卡片深蓝灰配色，内联 SVG 绘制延迟分布直方图与 `P50 / P95 / P99` 标尺，零外网 CDN、零纯黑 `#000000`、零 `setInterval` 轮询，所有动态文本均经 `html.escape(..., quote=True)` 转义防 XSS。
- **已知适用边界**：本工具专用于本机 IPv4 回环明文 `HTTP/1.1` 沙盒实例的基准测试与协议层容错验证，不支持远端主机压测、TLS/HTTPS 握手测试、HTTP/2 多路复用帧测试或分布式集群施压。

---

## 目录结构、离线单测与常见问题排障

```text
ChaosBench/
├── .github/workflows/ci.yml   # Ubuntu + Windows 双平台 Python 3.12 离线 CI
├── tests/
│   └── test_chaos_bench.py    # 23 个离线单测用例（围栏拦截、分位数、压测、8 路混沌、脱敏与重解析点防护）
├── .gitignore                 # 忽略字节码、state/ 报告输出与临时文件
├── CHANGELOG.md               # 版本演进记录（v1.0.0）
├── LICENSE                    # MIT 开源许可证
├── README.md                  # 项目技术文档（中英双语）
├── chaos_bench.py             # 核心单文件引擎（SafetyGate + LoadBench + ChaosFuzz + Sandboxes + SVG HTML）
└── pyproject.toml             # PEP 621 包元数据与 chaosbench 脚本入口定义
```

运行完整语法检查与离线单元测试（全程仅绑定本机高位临时回环沙盒，零外网请求、零 `.pyc` 残留，实测 **23 个测试用例**全部通过）：

```bash
python -B -m compileall -q chaos_bench.py tests
python -B -m unittest discover -s tests -v
```

### 常见问题排障表

| 现象 | 常见原因 | 处理方式 |
| :--- | :--- | :--- |
| 命令立即退出且返回码为 `2`，`stderr` 提示 `Port < 20000 rejected` | 目标端口位于 `[1024, 19999]` 区间，但未显式声明端口锁 | 将沙盒服务迁移至 `>= 20000` 端口，或显式追加 `--sandbox-port <PORT>` 一对一确认 |
| 传入 `--sandbox-port` 后仍报 `PROTECTED PORT`（退出码 `2`） | 目标端口命中内置 46 个 `PROTECTED_LIVE_PORTS` 或 `CHAOS_BENCH_PROTECTED_PORTS` | 保护端口围栏不可覆盖，请为被测沙盒更换非保护高位临时端口 |
| 使用 `http://[::1]:25000` 或内网 IP 报 `Host rejected` | 围栏严格限制主机名为 `127.0.0.1` 或 `localhost` 以防止流量越界 | 将被测沙盒绑定至 `127.0.0.1` 并使用 `http://127.0.0.1:<PORT>/...` 访问 |
| `chaos-fuzz` 中向量 `06` 或 `07` 判定 `FAIL` | 被测服务在未授权请求上返回了 `2xx`、`Access-Control-Allow-Origin: *` 或触发 `500` 异常 | 在被测服务入口补充 `Host`/`Origin` 校验、鉴权拦截与异常捕获，确保非法请求仅返回 `4xx` |
| 导出报告时报 `ValueError: Refusing to overwrite` 或 `reparse point` | `--json-out` / `--html-out` 指向了 `.py`/`.db` 等受保护后缀，或父目录含符号链接/NTFS 联接点 | 改用真实本地普通目录下的 `.json` 与 `.html` 文件路径（如 `./state/report.html`） |
| `load-test` 返回码为 `1` 且 `status_codes` 出现 `TIMEOUT` 或 `401` | 被测接口耗时超过 `--timeout` 或缺少必需鉴权请求头 | 通过 `--header "X-Sandbox-Token: ..."` 补齐凭证，或适当调大 `--timeout` 参数 |

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

<details>
<summary>English Documentation</summary>

# ChaosBench

**Sandbox-Only Loopback HTTP/1.1 P99 Load & 8-Vector Malformed-Packet Chaos Tester**

`ChaosBench` (`v1.0.0`) is a pure Python 3.12+ standard-library (`dependencies = []`, `sys.dont_write_bytecode = True`) loopback HTTP tail-latency benchmarker and raw-socket protocol chaos tester. Before allocating any socket, its non-bypassable `SafetyGate` validates the target and exits with code `2` (**0 bytes transmitted**) on any policy violation.

## Architecture & Safety Flow

```mermaid
flowchart LR
    A["Target URL / Port"] --> B["SafetyGate (IPv4 127.0.0.1 + 46 Protected Ports)"]
    B -->|"Policy Violation"| C["SafetyGateError (Exit 2 / 0 Bytes Sent)"]
    B -->|"Authorized Sandbox"| D["Keep-Alive Load Bench (R-7 P50..P99.9 + Resource Deltas)"]
    B -->|"Authorized Sandbox"| E["8-Vector Raw-Socket Fuzz (Malformed / FIN-RST / Traversal / Auth)"]
    D --> F["Offline Slate-Blue SVG HTML & Redacted JSON"]
    E --> F
```

## Core Capabilities

| Module | Highlights |
| :--- | :--- |
| **Zero-Byte Safety Fence (`check-target`)** | Allows only plain `http://` on `127.0.0.1` or `localhost`, pins socket dialing to IPv4 `127.0.0.1` (preventing IPv6 `[::1]` split), never follows `3xx` redirects, blocks 46 built-in `PROTECTED_LIVE_PORTS` plus additive `CHAOS_BENCH_PROTECTED_PORTS` / `--extra-protected-ports`, and enforces ports `>= 20000` unless locked 1:1 with `--sandbox-port`. |
| **Keep-Alive Load Engine (`load-test`)** | Barrier-synchronized worker threads with HTTP/1.1 connection pooling, untimed warmup, exact R-7 linear-interpolated `Min / Mean / P50 / P90 / P95 / P99 / P99.9 / Max` latencies, 16-bin tail-aware histograms, and cross-platform thread, OS handle/FD, and RSS leak delta telemetry. |
| **8-Vector Raw-Socket Chaos (`chaos-fuzz`)** | Injects `>64 KB` URI lines (`01`), corrupt binary headers & raw frames (`02`), mid-header `FIN` & `SO_LINGER` hard `RST` aborts (`03`), `100 MiB` empty-body & stalled `Content-Length` concurrency probes (`04`), literal & double-encoded `%252e%252e%252f` path traversal (`05`), cross-origin CSRF & `Host: evil.example` DNS rebinding (`06`), 36x12 concurrent malformed auth-token storm (`07`), and immediate post-chaos HTTP `200` liveness probes (`08`). |
| **Ephemeral Self-Bench (`suite-self-bench`)** | Launches isolated `ReferenceHardened` and `SqliteRestSandbox` (SQLite WAL) microservices in `TEMP`, executes load + chaos suites, verifies `0` residual listening ports on exit, and writes redacted `chaos-bench.v1` JSON and deep slate-blue (`#0f172a` / `#162033`) inline-SVG HTML reports (zero CDN, zero pure black, symlink/reparse write protection, full XSS escaping). |

## CLI Quick Start & Offline Tests

```bash
# Check version and target safety fence
python -B chaos_bench.py --version
python -B chaos_bench.py check-target --url http://127.0.0.1:25000/health --extra-protected-ports 25000

# Run full built-in sandbox load + 8-vector chaos benchmark
python -B chaos_bench.py suite-self-bench --targets all --requests 200 --concurrency 16 \
  --html-out ./state/chaos-report.html --json-out ./state/chaos-report.json

# Benchmark or fuzz a custom loopback sandbox on port >= 20000
python -B chaos_bench.py load-test --url http://127.0.0.1:28080/health --requests 300 --concurrency 16
python -B chaos_bench.py chaos-fuzz --host 127.0.0.1 --port 28080 --health-path /health --protected-path /api/stats

# Run all 23 hermetic offline unit tests
python -B -m compileall -q chaos_bench.py tests
python -B -m unittest discover -s tests -v
```

Licensed under the [MIT License](LICENSE).

</details>
