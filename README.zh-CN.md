# WeaverWard

![WeaverWard](https://raw.githubusercontent.com/VulnDreamer/WeaverWard/v0.5.0/docs/dashboard.png)

**安装新工具前，在本地检查 MCP 配置、Agent 指令和工具定义。**

[English](README.md) · [规则目录](docs/rules.md) · [Agent Skill](SKILL.md)

WeaverWard 只读取你指定的文件。扫描期间不联网、不启动 MCP 服务，也不会修改配置。
它能查找可疑指令、明文凭据、危险启动方式和容易混淆的工具名，还能分析多个工具一起使用时可能产生的风险。

## 0.5.0 · 本地权限仪表盘

[下载 Windows x64 免安装版](https://github.com/VulnDreamer/WeaverWard/releases/download/v0.5.0/WeaverWard-0.5.0-windows-x64.zip) · [PyPI](https://pypi.org/project/weaverward/) · [npm](https://www.npmjs.com/package/weaverward)

解压后运行未签名的 WeaverWard.exe。也可通过 Python 或 npm 启动，浏览器仅连接本机回环地址。关闭控制台停止服务。

```bash
python -m pip install weaverward==0.5.0
weaverward dashboard
# 或使用 npm 启动器
npx weaverward@0.5.0 dashboard
```

点击路径节点查看审批依据，切换变更前后，对符合条件的工具模拟人工确认。导入两份完整快照可比较增删、能力和审批状态。支持单组 JSON、JSONC、TOML 配置或工具清单，外部策略支持 JSON 和 JSONC。每份最多 300 项，请求体上限 2 MB。新清单留空沿用原清单，新策略留空表示无外部策略。

历史页仅在点击保存时将时间、前后评分、工具和高风险计数记入用户目录下的 `.weaverward/reviews.json`，保留最近 30 条。示例和模拟不计入历史。HTML 交互报告可离线打开。报告与 JSON 摘要包含工具名，分享前请检查。静态规则不能证明真实调用或审批生效。

## 先试一次安装预览

有 Node.js 的话，可以直接从 npm 运行，无需先安装：

```bash
npx weaverward scan examples/candidate-tools.json
npx weaverward whatif examples/benign-tools.json examples/candidate-tools.json
```

npm 包是一个薄启动器，实际运行的仍是 Python 本体，因此需要 Python 3.10 及以上版本，并装有 uv 或 pipx（或者已经装好的 WeaverWard）。

也可以用 Python 安装：需要 Python 3.10 及以上版本和 Git。下面的示例命令在克隆后的仓库根目录运行。

```bash
pipx install git+https://github.com/VulnDreamer/WeaverWard.git
weaverward scan examples/candidate-tools.json
weaverward whatif examples/benign-tools.json examples/candidate-tools.json
```

候选工具 `fetch_page` 能抓取网页，单独检查时没有告警。原来的工具集可以搜索文件、读取凭据库。
加入抓取工具后，`whatif` 会列出两条可能的路径，并返回退出码 1。

```text
FLOW-001  vault_lookup -> fetch_page
FLOW-004  fetch_page -> search_files | vault_lookup -> fetch_page
```

`|` 表示同一步可用的不同工具。审查时，可以先确认搜索范围是否包含私人文件，再检查抓取工具允许访问哪些域名。
这些路径来自静态推断，无法证明发生过数据外传，也无法确定客户端实际执行了哪些审批。

`whatif 现有配置 候选配置` 的两个文件各自只能包含一组服务或一份工具列表，名称不能跨文件重复。
预览只报告新增工具本身的问题和它参与的新组合。即使同一条规则以前命中过，也会展示新路径。
预览分数只针对本次新增内容。

## 审批设置如何改变风险

用下面两条命令检查同一份工具清单。

```bash
weaverward scan examples/review-tools.json
weaverward scan examples/review-tools.json --policy examples/review-policy.json
```

第一条命令识别出「读邮件 → 读取本地文件 → 发送消息」的高风险路径。第二条命令加载审批配置，发现外发前必须确认，该路径降为中风险。如果三步都明确自动批准，风险升为严重。报告还会列出一组建议改为人工确认的工具，可覆盖该规则下的全部自动路径。扫描器不会修改审批设置。

**能力置信度**反映证据有多充分，**路径严重度**还取决于审批状态。JSON 保留 `capabilities` 和 `paths`，新增 `capability_details`、`approvals`、`chains` 和 `review_gate`。SARIF 的 `codeFlows` 可逐步定位工具定义。

导出文件可使用 `mcp__服务器名__工具名`，也可在导出对象或单个工具上添加字符串字段 `server`。`--policy` 只适用于单一范围的配置、工具清单或 `whatif` 比较。程序不会自行搜索用户目录。支持的字段与优先级见[审批规则](docs/rules.md#app)。客户端全局开关、审批人和实际运行环境仍可能改变最终决定。

## 扫描项目

```bash
weaverward scan .
weaverward scan . --strict --no-ignore --fail-on medium --sarif-output audit.sarif
weaverward scan . --exclude 'fixtures/*' --format markdown --output report.md
weaverward scan ~/.cursor/mcp.json --format json
```

| 输入 | 识别范围 |
|---|---|
| 客户端配置 | 支持带 BOM 的 JSON、JSONC 和 Codex `config.toml`。识别 `mcpServers`、`servers`、`context_servers`、`mcp_servers` 及 `projects.*.mcpServers`。 |
| MCP 导出 | 具名工具数组、`tools`、`resources` 和 `prompts` 列表，包括 JSON-RPC `result` 包装及嵌套参数定义。 |
| 指令文件 | `SKILL.md`、`AGENTS.md`、`CLAUDE.md`、`GEMINI.md`、Copilot 指令、Cursor 规则、`.clinerules`、`.windsurfrules` 及 Agent Markdown。其他 Markdown 或文本文件可以直接指定路径。 |

目录扫描按文件和项目分开推断能力组合。想把两份配置放在一起评估时，用 `whatif`。
建议在仓库根目录运行，方便 SARIF 定位文件和行号。TOML 内联表、多行值可能定位到所在键或表。

默认跳过版本库、依赖和构建目录。可在扫描根目录的 `.weaverwardignore` 中每行写一个区分大小写的通配模式，
也可以重复使用 `--exclude`。带斜杠的模式匹配根目录相对路径，其余匹配文件名或目录名。
`*` 可以跨目录，空行和以 `#` 开头的行会被忽略。直接指定文件时不应用排除规则。
检查不受信任的改动时建议加 `--no-ignore`，防止项目自己隐藏检查目标。
本仓库只在根目录扫描时排除五份故意带风险的测试样例。运行 `weaverward scan examples` 可以单独检查它们。

### 如何读报告

报告分别列出已检查、主动排除、无关和无法完成检查的文件。检查不完整时不打分。
两个命令均支持文本、Markdown、JSON 和 SARIF。JSON 中的 `complete` 表示检查是否完整，
`counts` 统计风险数量，`paths` 保存结构化路径。`--sarif-output` 能在一次扫描中额外写出 SARIF。

| 退出码 | 含义 |
|---|---|
| 0 | 没有达到当前阻断等级的发现。默认模式仍需检查跳过记录。 |
| 1 | 至少一项达到 `--fail-on` 指定的等级。默认为 `high`，也可选 `critical`、`medium` 或 `low`。 |
| 2 | 参数、输入或输出错误。`scan --strict` 遇到跳过文件或未检查任何文件时也会返回 2。 |

`--fail-on never` 只关闭风险等级引起的失败，仍会保留错误。注入规则支持中英文，说明和修复建议为英文。
报告中可能含有名称、路径和匹配文本，分享前请检查内容。

## GitHub Action

[英文示例](README.md#github-action)展示了如何在 CI 运行。`path` 可指定单个文件或项目目录。扫描单个配置或工具清单时，可通过 `policy` 指定审批文件。
建议在正式工作流中固定经过审查的提交。默认在运行器本地写出 `weaverward.sarif`。
设置 `sarif-file: ""` 可关闭输出，`fail-on-high: "false"` 允许只报告风险。
将报告上传到 Code Scanning 需要另行配置。

v0.5.0 · [MIT 许可证](LICENSE)
