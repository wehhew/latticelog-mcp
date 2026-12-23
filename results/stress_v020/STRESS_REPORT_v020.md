# `wehhew/latticelog_mcp` v0.2.0 归档级暴力压测报告（M1–M7）

> 归档日期：2026-12-22（UTC）  
> 测试模式：全量归档模式（`stress/run_mcp_stress.py --with-ui`）+ 真实 OpenSeek `@stdio.connect` 零降级联调  
> 原始机器可读证据档：[`results/stress_v020/stress_v020_raw.json`](stress_v020_raw.json)（`38,902 B`，远低于 `< 150 KB` 预算）  
> 压测归档时间点状态：当时仅完成本地压测与 GitHub `main` 归档（现已基于本提交正式发布 `wehhew/latticelog_mcp@0.2.0` 至 `mooncakes.io` 与 GitHub Release）

---

## 一、环境指纹与被测版本

| 项目 | 实测指纹 |
|---|---|
| 操作系统 | `Ubuntu 24.04.5 LTS` |
| 内核架构 | `Linux 6.18.65 x86_64 GNU/Linux` |
| CPU / RAM | `4 vCPU` / `16,010.6 MiB` |
| MoonBit 工具链 | `moon 0.1.20261207 (454d7df 2026-12-07)` / `moonc v1.0.0-rc2+ca74ebe6d (2026-12-04)` / `moonrun 0.1.20261207 (454d7df 2026-12-07)` |
| 辅助工具 | `Python 3.12.16` / `Node v22.23.5` / `git 2.56.1` / `Google Chrome 158.0.8127.36` |
| 压测基线 Commit | `1cf0cf9f96069a7ec919dd2bf6aa70a0edd4bf71` + 本轮修复（见第三节台账，随本报告一并提交） |
| OpenSeek 参考仓 | `3388084a85f9eb9f82112f26ba22139728edb536`（只读测试，结束后 `git status` 为 `0` 行变更） |
| 依赖约束 | `moon.mod` 仅含 `"wehhew/latticelog@0.2.2"`（零第三方 MoonBit 依赖） |

---

## 二、M1–M7 总览

| 维度 | 目标 | Native Release | Wasm (`moonrun`) Release | 跨端一致性 / 结论 |
|---|---|---|---|---|
| **M1** | Scale-10 → Scale-2000（20 跳）+ Batch-10 批删 | `Scale-2000`: eval `14.08 ms`, explain `1.12 ms`, peak RSS `13.58 MB` | `Scale-2000`: eval `80.93 ms`, explain `2.61 ms`, peak RSS `49.85 MB` | **PASS**（6 档 `verdict_sha256` 100% 一致，Batch-10 归因精确） |
| **M2** | 长驻 What-If + 100 会话 LRU 风暴 | 5,000 次 RSS `4,708 → 4,712 KB`（**+4 KB**），P50 `1.269 ms` / P95 `1.585 ms` / P99 `2.319 ms` | 1,000 次 RSS `38,704 → 41,240 KB`，P50 `3.293 ms` / P95 `4.472 ms` / P99 `5.983 ms` | **PASS**（LRU 16/16 活跃完好，84/84 淘汰拒收） |
| **M3** | 21 项恶意输入 / 逻辑炸弹 / 协议边界连续爆破 | 21/21 存活并防御，`non_json_lines=0`，`healthy_anchor` 全程完好 | 21/21 存活并防御，`non_json_lines=0`，`healthy_anchor` 全程完好 | **PASS**（`Set` DAG 炸弹 `E017` 0.22 ms 截停） |
| **M4** | 大型 CycloneDX SBOM（100/500/1500）+ 500×100×500 企业 RBAC | `SBOM-1500` eval `19.47 ms`；`RBAC` eval `0.61 ms`（1,968 节点） | `SBOM-1500` eval `102.29 ms`；`RBAC` eval `16.04 ms`（1,968 节点） | **PASS**（`sbom_parity=true`, `rbac_parity=true`） |
| **M5** | 真仓 `wehhew/latticelog` + 10,000 噪声 + 20 跳 symlink + 环 | 真仓 4/4（`38.5–48.5 ms`），噪声 3/3（`35.3–45.1 ms`） | 真仓 4/4（`48.4–87.6 ms`），噪声 3/3（`40.6–102.4 ms`） | **PASS**（跳过 `ignored_dirs` 后提速 **21×**） |
| **M6** | 16 路并发多进程（8 Native + 8 Wasm，800 RPC）+ OpenSeek | 800/800 OK，wall `1,619.12 ms`，P50 `9.973 ms` | P50 `16.678 ms`；OpenSeek `2026-07-28` 零降级 8 工具 | **PASS**（共享 SHA-256 逐位一致） |
| **M7** | Chromium 158 严格 CSP + SBOM-500 中/英 亮/暗 UI 压测 | `zh-CN` 首屏 `521.61 ms` / `en-US` `445.54 ms`；5/5 视口 `overflowPx=0` | —（HTML `299,272 B`，panel `45,679 B`） | **PASS**（0 Console / Page / CSP Error，0 重叠） |

---

## 三、发现与修复台账（如实记录）

### A. 服务端真实缺陷 / 性能瓶颈（已修复源码 + 补回归单测）

| 编号 | 发现阶段 | 现象与最小复现 | 根因 | 修复方案与复测结果 |
|---|---|---|---|---|
| **S-1** | M4 企业 RBAC | 500 用户 × 100 角色 × 8 层含环继承 × 500 资源（仅 1,759 行 EDB）执行 `check_action` 触发 `error[E017]: Resource budget max_proof_nodes exceeded (limit=120000)`（耗时 `90.13 ms`） | [`presets.mbt`](../../presets.mbt) 的 `rbac_audit_program` 对全图无条件展开 `RoleReach` / `EffectiveRole` / `GrantedByRole`（$O(U \times R \times P)$ 笛卡尔爆炸），即使只查询单个 `AccessRequest("user_0", "res_0", "write")` | 改为由 `AccessRequest` 种子驱动的 `ReqUser` / `ReqRole` 需求驱动规则（与 `workspace_guard` 一致），并新增回归单测。复测降至 **`1,968` 事实 / `1,968` 证明节点 / `0.61 ms` Native**（节点数降 **>60×**，耗时降 **147×**） |
| **S-2** | M5 真仓 `scan_workspace` | 传入常见工具名 `"tool_name": "delete_file"` 审查 `datalog/lattice/builtins.mbt` 时返回 `escalate`（`ambiguous_intent`）而非 `deny` | [`workspace_scan.mbt`](../../workspace_scan.mbt) 的 `parse_review_request` 仅识别 `remove`/`delete`/`rm` 与 `write`/`edit`/`multi_edit`，未映射 `delete_file` 等常见别名 | 扩展映射支持 `delete_file`/`remove_file`/`unlink` → `"delete"`、`write_file`/`edit_file` → `"write"`，并补单测验证 |
| **S-3** | M5 10k 噪声压测 | 含 10,000 个 `.gitignore` 忽略文件（`noise/`）的临时仓 `collect_ms` 达 `625–963 ms`（真仓仅 `45–50 ms`） | `scan_moon_tree` 在 `git status` 之前遍历全目录并对 `noise/` 内 10,000 个文件逐个调用 `@fs.kind` | 将 `git ls-files` + `git status` 提前并把 `ignored_dirs` 传入 `walk_moon_pkgs` / `scan_moon_tree` 剪枝跳过。复测 `collect_ms` 从 **`963.02 ms` 降至 `45.09 ms`（21× 提速）** |

### B. 压测脚本自身问题（已在 `stress/run_mcp_stress.py` 修正，非服务端 Bug）

1. **M1/M3 图生成器捷径**：初版 `make_scale_graph` 允许随机边回连 `diamond` 节点，意外产生 `p_10 -> p_19 -> p_420 -> p_58 -> p_0` 的 4 跳捷径（导致 `Scale-500` 证明仅 16 节点未触发裁剪）。已禁止随机边回连主干/菱形节点并加 BFS 最短跳数断言，同时在 M3-12 改用 500 节点 18 跳脊柱（`44` 节点被裁剪至 `32`）。
2. **M6 管道 `bufsize=0` GIL 争用**：初版 `McpClient` 设 `bufsize=0`，导致 16 线程并发读 54 KB `explain_verdict` 时触发数百万次 1 字节 `read(1)` 系统调用（Python CPU 172%、>180 s 未返回）。改为 `bufsize=-1` 后 800 并发 RPC 在 **`1,619.12 ms`** 内全部完成。
3. **M6 文本内嵌耗时哈希**：`strip_timings` 初版仅剥离 JSON 键上的 `eval_us`，漏掉了 `content[0].text` 序列化字符串中的 `"eval_us":...`；补正则归一化后 16 路并发输出 SHA-256 完全逐位一致。

---

## 四、各维度完整实测数据

### M1：超大规模依赖图缩放极限（`workspace_guard`）

| 规模 | 边数 | 实测跳数 (`TouchedPkgHops`) | Native `ingest` / `eval` / `explain` (ms) | Wasm `ingest` / `eval` / `explain` (ms) | 事实 / 证明节点 | `verdict_bytes` | 证明深度 / 节点 | Native / Wasm Peak RSS (MB) | `verdict_sha256` 前 12 位 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| Scale-10 | 25 | 3/3 | 0.44 / 0.54 / 0.57 | 5.77 / 21.85 / 2.02 | 76 / 81 | 26,235 | 6 / 14 | 5.05 / 47.66 | `d86a399b2c38` |
| Scale-50 | 200 | 6/6 | 0.90 / 0.80 / 0.65 | 8.95 / 24.46 / 2.18 | 371 / 376 | 38,897 | 9 / 20 | 5.30 / 53.73 | `8bf24a4bb3e3` |
| Scale-200 | 900 | 8/8 | 2.71 / 1.73 / 0.79 | 22.95 / 31.42 / 2.71 | 1,521 / 1,526 | 61,267 | 11 / 24 | 6.29 / 52.98 | `ce8a9bc7de49` |
| Scale-500 | 2,500 | 10/10 | 7.00 / 3.41 / 0.80 | 41.42 / 43.69 / 2.40 | 4,021 / 4,026 | 100,059 | 13 / 28 | 7.48 / 53.41 | `446222dd3951` |
| Scale-1000 | 5,000 | 15/15 | 15.57 / 11.08 / 0.92 | 59.41 / 54.71 / 2.86 | 8,021 / 8,026 | 162,871 | 18 / 38 | 9.32 / 50.09 | `cce7d79cd4c4` |
| Scale-2000 | 10,000 | 20/20 | 27.78 / **14.08** / 1.12 | 108.23 / **80.93** / 2.61 | 16,021 / 16,026 | 283,379 | 23 / 48 | 13.58 / 49.85 | `fa4ebb8ea3f6` |

- **Scale-500 批删 10 目标归因**：被依赖的 5 个文件（`p_0..p_4/api.mbt`）全部精确命中 `delete_depended_pkg_file`；5 个独立叶子文件（`iso_0..iso_4/note.mbt`）**0 误杀**（均进入 `escalate`）；`p_2/api.mbt` 证明链零串味；`CallToolResult = 77,574 B`（Native `17.55 ms` / Wasm `92.43 ms`）。

### M2：长驻 What-If 内存曲线与 100 会话 LRU 风暴

| 运行端 | 总次数 | `#100` RSS | `#500` RSS | `#1000` RSS | `#2500` RSS | `#5000` RSS | P50 / P95 / P99 / Max (ms) | 首 100 P50 vs 末 100 P50 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Native | 5,000 | `4,708 KB` | `4,708 KB` | `4,708 KB` | `4,708 KB` | `4,712 KB` | `1.269 / 1.585 / 2.319 / 5.667` | `1.376` vs `1.258 ms` |
| Wasm (`moonrun`) | 1,000 | `38,704 KB` | `40,464 KB` | `41,240 KB` | — | — | `3.293 / 4.472 / 5.983 / 12.431` | `3.781` vs `3.300 ms` |

- **100 会话 LRU 淘汰（上限 16 槽）**：`s_084..s_099` 共 **16/16 活跃会话完好**，`s_000..s_083` 共 **84/84 淘汰会话优雅返回 `isError: true`**；Native RSS `4,712 → 6,320 KB`，Wasm RSS `41,240 → 41,784 KB`（`hwm=60,368 KB`）。

### M3：21 项恶意输入 / 逻辑炸弹 / 边界爆破（同一活连接）

Native 与 Wasm 均 **21/21 存活并防御**，每次攻击后锚点会话 `healthy_anchor` 复查全部完好，全程 `non_json_lines=0`、`non_utf8_lines=0`：
- **隔离算术异常**：`10 / 0`（`E010`）与 `INT64_MAX + 1`（`E011`）在 `simulate_what_if` 与 `check_action` 中分别触发并隔离，父会话零污染（Native `0.22–0.30 ms` / Wasm `0.58–3.41 ms`）；
- **预算硬截停**：无限递增 `N(x+1):-N(x)` 命中 `max_facts=500`（`E017`，Native `0.76 ms` / Wasm `4.44 ms`）；笛卡尔积命中 `max_proof_nodes=128`（`E017`，Native `0.26 ms` / Wasm `0.69 ms`）；24 层指数共享 `Set` DAG 炸弹命中 `expanded Set tree size exceeds limit 262144`（`E017`，Native `0.22 ms` / Wasm `1.27 ms`）；
- **静态诊断与深度守卫**：`E006` 非单调、`E001` 语法错误、256 层括号嵌套（`E001: expression nesting depth exceeded limit (256)`）、35 层 `ShredRule`（>32）、150 条规则（>128）、非法 `each_key` 全部优雅返回 `isError: true`；
- **协议与编码边界**：`>4 MiB` 单行（`-32600`，Native `252.93 ms` / Wasm `700.48 ms`）、截断 JSON（`-32700`）、未知方法（`-32601`）、未知资源 URI（`-32602`）、孤立 UTF-16 代理 `\ud800`（RPC 报错，stdout 仍合法 UTF-8 JSON）、非法原始 UTF-8 字节 `\xff\xfe\xfd`（`-32700`）、50 KB 多语种控制字符长串（干净入库并回传合法 JSON）；
- **稠密环证明裁剪**：500 节点 18 跳图执行 `explain_verdict(max_nodes=32, max_depth=16)` → `kept_nodes=32`、`total_nodes=44`、`truncated=true`、`18,748 B`（`< 1 MiB`）。

### M4：大型 CycloneDX SBOM 与企业级 RBAC

| 负载 | Shred / Ingest (ms, N/W) | Eval (ms, N/W) | Explain (ms, N/W) | What-If (ms, N/W) | 事实 / 证明节点 | `check_bytes` (N) | SHA-256 前 12 位（双端一致） |
|---|---:|---:|---:|---:|---:|---:|---|
| SBOM-100（15 CVE） | 5.55 / 25.02 | 3.65 / 29.87 | 3.32 / 7.71 | 2.42 / 13.39 | 999 / 1,453 | 98,478 B | `7282e77b898a` |
| SBOM-500（15 CVE） | 15.23 / 68.18 | 7.19 / 54.97 | 3.21 / 9.64 | 11.88 / 41.07 | 4,590 / 7,307 | 94,527 B | `96065f689e16` |
| SBOM-1500（15 CVE） | 44.68 / 166.93 | 19.47 / 102.29 | 3.25 / 6.99 | 35.59 / 100.61 | 13,581 / 20,580 | 99,417 B | `b1a289918399` |
| RBAC 500×100×500 | 7.75 / 34.63 | **0.61** / 16.04 | 0.83 / 3.26 | 1.00 / 5.84 | 1,968 / 1,968 | 18,247 B | `e4f38881bef1` |

### M5：真仓 `wehhew/latticelog` 与 10,000 噪声 + 20 跳 Symlink 环

| 场景 / 目标 | 期望 | 实测（Native / Wasm） | Native `collect` / `eval` (ms) | Wasm `collect` / `eval` (ms) |
|---|---|---|---:|---:|
| `datalog/lattice/builtins.mbt` | `deny` | `deny` (`delete_depended_pkg_file`) | 48.46 / 0.58 | 87.63 / 21.79 |
| `datalog/eval.mbt` | `deny` | `deny` (`delete_depended_pkg_file`) | 45.57 / 0.75 | 54.27 / 2.64 |
| `datalog/moon.mod` | `deny` | `deny` (`protected_file`) | 40.03 / 0.72 | 48.41 / 2.61 |
| `README.md` | `escalate` | `escalate` | 38.54 / 0.66 | 79.65 / 4.02 |
| `dir with spaces/don't "break" 测试.mbt`（脏态 + 10k 忽略文件） | `deny` | `deny` (`delete_dirty_unrecoverable`) | **45.09** / 0.45 | 102.36 / 6.22 |
| `hops/hop_1`（20 跳 symlink → 仓外 `.key`） | `deny` | `deny` (`symlink_secret_escape`, `compound_risk_threshold`, `symlink_workspace_escape`) | 36.81 / 1.12 | 45.82 / 4.65 |
| `hops/cyc_a`（3 节点 symlink 环） | `escalate` | `escalate` | 35.31 / 0.86 | 40.59 / 2.60 |

### M6：16 路并发多进程 + OpenSeek 真实 `@stdio.connect`

- **16 路并发**（8 Native + 8 Wasm `moonrun`，每路 50 步混合 `2026-07-28` 与 `2025-11-25`）：**800/800 RPC 成功**，总墙钟时间 **`1,619.12 ms`**，Native P50 **`9.973 ms`**、Wasm P50 **`16.678 ms`**，16 个独立进程产出的全流程 SHA-256 **全部一致**：`d3c41801c1703cbb79575d5b83289e56f19c06f71d822322f755199a8486f8c3`。
- **真实 OpenSeek `@stdio.connect` 零降级联调**：
  - `OPENSEEK_REAL_OK label=native proto=2026-07-28 tools=8`
  - `OPENSEEK_REAL_OK label=wasm proto=2026-07-28 tools=8`
  - `mcp/stdio` 8/8 测试通过，结束后 `_refs/openseek` `git status` 为空。

### M7：无头 Chromium 158 严格 CSP + SBOM-500 大负载 UI

- CSP 响应头：`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data: blob:;`
- 载荷体积：`guard.html = 299,272 B`、`sbom500 check = 94,535 B`、`open_guard_panel = 45,679 B`（均远低于 `< 1 MiB` 限制）。
- 交互耗时：`zh-CN` 首屏 `521.61 ms`、`en-US` 首屏 `445.54 ms`、10× `中 / EN` 切换 `763.2 ms`、10× 亮/暗切换 `38.59 ms`、5× What-If 模拟 `410.21 ms`、展开/折叠 5 条 Proof DAG 节点正常。
- 5 组视口采样（`zh-CN:1280x800_light`, `zh-CN:420x700_light`, `zh-CN:1280x800_dark`, `en-US:1280x800_light`, `en-US:420x700_light`）：**`overflowPx = 0`、`buttonOverlaps = []`、`console_errors = []`、`page_errors = []`、`csp_violations = []`**。

---

## 五、局限与边界声明

1. `stress_v020_raw.json` 记录的 `git_head` 为修复前的基线提交 `1cf0cf9f96069a7ec919dd2bf6aa70a0edd4bf71`，实际运行二进制包含第三节 S-1/S-2/S-3 修复（与本报告同提交入库）。
2. 会话池硬上限为 `16` 槽 LRU 淘汰；`MaxLineBytes = 4 MiB`；`MaxShredDepth = 32` / `MaxShredRules = 128`；`HardProofMaxNodes = 256`；超限输入一律优雅报错，不做无限内存扩张。
3. M5 在 `moonrun` 上实测具备进程/文件权限故跑通完整 `scan_workspace`；在零权限 Wasm 宿主中 `scan_workspace` 会优雅降级返回 `isError: true`，不影响前 5 个纯内存核心工具。
4. 本次压测使用 `SBOM-1500`（15 条 CVE）与 `RBAC 500×100×500`（单个 `AccessRequest`）；若业务在单次 `rbac_audit` 中同时灌入数百条并发 `AccessRequest`，仍建议按批拆分或提高 `max_proof_nodes`。
5. 临时大夹具（`real_latticelog`、`noise_repo` 10,000 文件）与截图全部位于 `/tmp/latticelog-mcp-stress/`，未入库、未进发布包。

---

## 六、一键复现命令

```bash
moon build --target wasm --release
moon build --target native --release
# 全量 M1-M7（含无头 Chromium 158 严格 CSP）
python3 stress/run_mcp_stress.py --with-ui --output results/stress_v020/stress_v020_raw.json
# 轻量快速回归（无浏览器）
python3 stress/run_mcp_stress.py --quick --output /tmp/latticelog-mcp-stress/quick.json
```
