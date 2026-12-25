# webmcpgate

[![CI](https://github.com/LeeJUNhao791/webmcpgate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/webmcpgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/webmcpgate)](https://github.com/LeeJUNhao791/webmcpgate/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

**面向 WebMCP（`navigator.modelContext`）浏览器代理工具暴露面的离线静态安全、跨域 iframe/CSP 边界与 Schema 膨胀契约门禁 — 纯 Python 3.11+ 标准库，零第三方运行时依赖，零浏览器执行。**

> 发布至 PyPI 后可直接安装 `v0.1.1`（`pip install webmcpgate` / `uvx webmcpgate`），也可在全新虚拟环境中从源码安装（`pip install .`）。GitHub 标签 `v0.1.1` 与 `pyproject.toml` 中的 `0.1.1` 一致；`webmcpgate --version` 输出 `webmcpgate 0.1.1`。

*纯 Python 3.11+ 标准库 &middot; 零第三方运行时依赖 &middot; 零浏览器/JS 运行 &middot; 跨平台（Linux / macOS / Windows）*

[离线演示输出](docs/assets/webmcpgate-demo-transcript.txt) &middot; [演示运行脚本](examples/run_demo.py) — *15 秒终端 GIF 与概览 SVG 均由内置合成结账样例（`examples/vulnerable-checkout/` 与 `examples/hardened-checkout/`，仅使用 `.invalid` 域名与非生产占位令牌）的真实离线 CLI 运行结果渲染，并非真实线上站点或浏览器录屏。*

![webmcpgate 15 秒离线静态 WebMCP 契约门禁演示](docs/assets/webmcpgate-demo.gif)

![webmcpgate 捕获未护栏结账变更、通配符 postMessage、CSP 漂移、Schema 膨胀、描述投毒与 Cookie 泄露 vs 加固通过对比](docs/assets/webmcpgate-demo.svg)

---

## 为什么需要 `webmcpgate`？

WebMCP（`navigator.modelContext`、声明式 `<form toolname="...">` 以及 `.well-known/webmcp.json`）允许网站直接向浏览器内 AI 代理暴露结构化工具。未经审计的 WebMCP 工具面会直接引入浏览器同源安全风险：变更类工具（`checkout`、`transfer`、`delete`、`POST`/`DELETE`）在缺少 `requestUserInteraction()` 人工确认时被自动调用；`readOnlyHint: true` 标注与实际写操作自相矛盾；通配符 `postMessage(..., "*")` 或缺少 `event.origin` 白名单的 `message` 监听器桥接至 `modelContext`；缺失 `frame-ancestors`、包含 `'unsafe-inline'` 的 CSP 或未沙箱化的第三方 iframe；照搬后端 REST API 导致 Schema 膨胀烧毁代理上下文；工具描述夹带不可见 Unicode 或提示词注入；以及处理器直接把 `document.cookie` 或 `localStorage` 序列化进工具返回值。

`webmcpgate` 仅使用 Python 3.11+ 标准库执行快速、只读、确定性的离线静态门禁：

1. **`WM1xx` 变更工具与 `readOnlyHint` 护栏** — 审计 `navigator.modelContext.registerTool(...)`、`provideContext(...)`、声明式 `<form toolname="...">` 与 `.well-known/webmcp.json`，要求状态变更工具显式声明 `readOnlyHint: false` 并具备人工确认护栏（`requestUserInteraction`、`confirm`、`requireUserConfirmation`、`humanApproval`），同时拦截与写操作冲突的 `readOnlyHint: true`（`WM101`、`WM102`）。
2. **`WM2xx` 跨域 `postMessage`、iframe 与 CSP 边界** — 检出通配符 `postMessage(..., "*")` 及缺少严格 `event.origin` 白名单校验的 `message` 监听器（`WM201`）；跨 HTML `<meta>`、`_headers`、`vercel.json` 与 `netlify.toml` 校验 `Content-Security-Policy`（`frame-ancestors`、`'unsafe-inline'`、`'unsafe-eval'`），并拦截未沙箱化或沙箱失效的跨域 `<iframe>`（`WM202`）。
3. **`WM3xx` Schema Token 膨胀与描述投毒检测** — 按配置限制单工具属性数、嵌套深度与静态目录 Token 预算（`WM301`）以阻止朴素 REST-API-to-WebMCP 倾倒，并捕获工具/参数描述中的提示词覆盖指令（`ignore previous instructions`、`bypass confirmation`、`exfiltrate`、`<tool_call>`）及零宽/BiDi/Unicode 标签（`U+E0000`–`U+E007F`）隐写（`WM302`）。
4. **`WM4xx` 执行返回与凭据/PII 边界** — 检测工具 `execute` 处理器是否读取或序列化 `document.cookie`、`localStorage`、`sessionStorage`、`Authorization`/`Bearer` 头、硬编码令牌或敏感凭据/PII 字段至工具返回值（`WM401`）。

---

## 15 秒快速上手

### 从 PyPI 安装（发布后可用）

```bash
# 安装到虚拟环境，或通过 uvx 临时运行
pip install webmcpgate
uvx webmcpgate --version
```

### 免安装直接运行

```bash
PYTHONPATH=src python -B -m webmcpgate --version
python -B examples/run_demo.py
```

### 源码 / 可编辑安装

```bash
python -m pip install --no-deps -e .
webmcpgate --version
```

### 核心工作流示例

```bash
# 1. 在合成脆弱结账样例上捕获 WM101-WM401（退出码 1）并生成只创建报告包
webmcpgate scan examples/vulnerable-checkout --profile checkout --out ./webmcpgate-report

# 2. 验证加固后的合成结账样例干净通过（退出码 0）
webmcpgate scan examples/hardened-checkout --profile checkout

# 3. 查看内置配置或直接向 stdout 输出 JSON / Markdown / 零脚本 CSP HTML
webmcpgate profiles
webmcpgate scan path/to/site --profile strict --format json
```

---

## 确定性检测规则表（`WM101`–`WM401`）

| 规则编号 | 规则族 | 严重级别 | 置信度 | 检测内容 |
| :---: | :---: | :---: | :---: | :--- |
| `WM101` | `WM1xx` | high | high / medium | `registerTool`/`provideContext`/`<form toolname>`/`.well-known/webmcp.json` 中的状态变更工具缺少 `readOnlyHint: false` + 人工确认护栏（或启用 `toolautosubmit`）。 |
| `WM102` | `WM1xx` | high / medium | high / heuristic | 工具声明 `readOnlyHint: true`（或 `toolreadonly="true"`），但处理器、表单或清单实际执行 `POST`/`PUT`/`PATCH`/`DELETE` 或宣称状态变更。 |
| `WM201` | `WM2xx` | high | high | 通配符 `postMessage(..., "*")` 或缺少严格 `event.origin` 白名单校验的 `window.addEventListener("message", ...)` / `onmessage`。 |
| `WM202` | `WM2xx` | high | high | 缺失 CSP、缺失或通配 `frame-ancestors`、`script-src` 含 `'unsafe-inline'`/`'unsafe-eval'`，或跨域 `<iframe>` 未设 `sandbox` / 同时启用 `allow-scripts allow-same-origin`。 |
| `WM301` | `WM3xx` | high / medium | high / heuristic | 膨胀的 `inputSchema` 超出单工具属性数、嵌套深度、描述长度、工具总数或静态目录 Token 预算（`chars / 4` 静态估算）。 |
| `WM302` | `WM3xx` | high | high | 工具或参数描述中的提示词覆盖指令（`ignore previous instructions`、`bypass confirmation`、`exfiltrate`、`<tool_call>`）或零宽/BiDi/Unicode 标签字符隐写。 |
| `WM401` | `WM4xx` | high | high / medium | 工具 `execute` 处理器将 `document.cookie`、`localStorage`/`sessionStorage`、`Authorization` 头、硬编码密钥或凭据/PII 字段直接序列化进工具输出。 |

---

## CLI 参考与三态退出码契约

| 命令 | 用途 | 关键参数 |
| --- | --- | --- |
| `webmcpgate scan <path>` | 对目录或单文件执行只读离线静态扫描（支持 `.html`、`.htm`、`.js`、`.mjs`、`.cjs`、`.ts`、`.tsx`、`.jsx`、`.json`、`_headers`、`vercel.json`、`netlify.toml`） | `--profile default\|strict\|checkout`, `--format text\|json\|markdown\|html`, `--out <new-dir>`, `--fail-on high\|medium\|low`, `--max-files N`, `--max-file-bytes N` |
| `webmcpgate profiles` | 列出内置 WebMCP 严格度配置与静态预算阈值 | `--format text\|json` |
| `webmcpgate --version` | 输出已安装版本号（`webmcpgate 0.1.1`）并退出 `0` | — |

### 三态退出码契约

| 退出码 | 状态 | 含义 |
| :---: | :---: | :--- |
| `0` | `pass` | 未触发达到 `--fail-on` 阈值的阻塞问题（或 `profiles` / `--version` 成功执行）。 |
| `1` | `fail` | 工具面已完成检查；至少一条 `WM101`–`WM401` 问题达到或超过阻塞阈值。 |
| `2` | `unable` | 参数无效、未知 profile、文件缺失/为空/不支持/不可读/超限、路径穿越（`..`）、软链接/Windows 重解析点逃逸、目录下无支持文件，或已存在的 `--out` 被拒（`E_OUTPUT_EXISTS`）。 |

---

## 内置严格度配置表

| 配置名称 | 单工具属性上限 | 目录 Token 预算 *（静态估算）* | 工具数上限 | 严格变更关键词 | 默认 `--fail-on` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `default` *（默认）* | `20` | `2,400` | `16` | 核心变更动词 + HTTP 方法 | `medium` |
| `strict` | `12` | `1,200` | `10` | 核心 + 扩展变更动词 | `low` |
| `checkout` | `15` | `1,600` | `12` | 核心 + 电商/结账动词 | `medium` |

---

## 诚实离线来源说明与边界

`webmcpgate` 刻意保持轻量、离线与确定性，请了解其明确边界：

- **纯合成离线演示样例**：`examples/vulnerable-checkout/`、`examples/hardened-checkout/`、演示文本、概览 SVG 与 15 秒 GIF 均通过 `examples/run_demo.py` 在本地真实 CLI 运行生成，仅使用 `.invalid` 域名与合成占位令牌（`ghp_syntheticDemoToken000000`，且在全部报告中自动擦除为 `<REDACTED_SECRET>`），不包含任何真实站点、真实密钥或宿主机路径。
- **静态分析与浏览器运行时验证的区别**：`webmcpgate` 绝不启动浏览器，也绝不执行不受信任的 JavaScript。Schema Token 预算基于确定性静态启发式公式（`chars / 4`，非真实模型分词器）；运行时动态拼接的工具或由反向代理在 `_headers`/`vercel.json`/`netlify.toml` 之外注入的响应头，仍需配合浏览器集成测试验证。
- **失败关闭安全护栏与只创建报告**：强制限制文件数与单文件体积上限，拒绝 `..` 路径穿越以及 POSIX 软链接 / Windows 重解析点（`exit 2`），`--out <new-dir>` 以严格只创建模式（`O_CREAT | O_EXCL`）写入 `report.json`、`report.md` 与 `report.html`。
- **强制脱敏与零脚本 CSP HTML**：跨 stdout、stderr、JSON、Markdown 与零脚本 CSP 加固版 HTML（`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';`）自动将宿主机用户路径（`C:\Users\*`、`D:/Users/*`、`/Users/*`、`/home/*`）脱敏为 `<USER_HOME>`，并将密钥前缀（`ghp_*`、`github_pat_*`、`sk-*`、`AKIA*`、`ASIA*`、`AIza*`、`hf_*`、`xoxb-*`、`glpat-*`）擦除为 `<REDACTED_SECRET>`。

---

## 本地验证

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

另见 [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)、[CHANGELOG.md](CHANGELOG.md) 与 [LICENSE](LICENSE)。
