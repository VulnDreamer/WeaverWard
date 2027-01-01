# WeaverWard

[English](README.md) · **简体中文** · [v0.5.0](https://github.com/VulnDreamer/WeaverWard/releases/tag/v0.5.0) · [PyPI](https://pypi.org/project/weaverward/0.5.0/) · [npm](https://www.npmjs.com/package/weaverward) · [MIT](LICENSE)

在安装 MCP 工具前，检查它能读取什么、能把信息发往哪里，以及哪些步骤需要人工确认。WeaverWard 在本地分析你选择的配置、工具清单和 Agent 指令，扫描时不联网、不启动 MCP 服务、不改写配置。

[Windows x64 免安装版](https://github.com/VulnDreamer/WeaverWard/releases/download/v0.5.0/WeaverWard-0.5.0-windows-x64.zip) · [SHA-256](https://github.com/VulnDreamer/WeaverWard/releases/download/v0.5.0/WeaverWard-0.5.0-windows-x64.zip.sha256) · [规则目录](docs/rules.md) · [Agent Skill](SKILL.md)

## 打开权限仪表盘

**Windows** 用户可完整解压 ZIP，运行未签名的 `WeaverWard.exe`。浏览器会打开本机页面，关闭控制台即可停止服务。

**Python 3.10+** 用户可运行

```bash
python -m pip install weaverward==0.5.0
weaverward dashboard
```

**npm** 启动器优先使用已安装的同版本 Python 包，也可通过 `uvx` 或 `pipx` 获取。首次下载依赖需要联网。

```bash
npx weaverward@0.5.0 dashboard
```

## 用内置示例看懂审批路径

启动后，选择「变更前」和「变更后」，再点击 `send_message` 查看审批依据。两份示例都包含读取邮件、读取文件、外发消息三个步骤。

| 外发策略 | 路径风险 | 示例评分 |
| --- | --- | --- |
| 三步全部自动允许 | 严重 | 60 / 100 |
| 外发前需要人工确认 | 中等 | 90 / 100 |

![工具权限路径与审批依据](https://raw.githubusercontent.com/VulnDreamer/WeaverWard/v0.5.0/docs/dashboard.png)

评分来自静态规则，无法证明实际发生过数据传输，也不能保证客户端会执行审批。可以对符合条件的工具模拟人工确认，退出模拟后恢复原对比。

### 导入自己的配置

- 每侧导入一组 MCP 服务配置或工具清单，支持 JSON、JSONC 和 TOML。每份最多 300 项，请求体合计最多 2 MB。可另附 JSON 或 JSONC 审批策略。
- 新清单留空会复用原清单。新策略留空表示不加载外部策略。仪表盘对比两份完整快照，命令行 `whatif` 则评估追加工具带来的变化。
- 「审查历史」只保存手动选择的最近 30 次记录。时间、评分和计数写入 `~/.weaverward/reviews.json`，示例与模拟不存档。离线 HTML 报告和 JSON 摘要包含工具名，分享前请检查。

## 在命令行预览新增工具

以下命令在仓库根目录运行。安装包用户也可以下载[原工具清单](examples/benign-tools.json)和[候选工具清单](examples/candidate-tools.json)，按保存位置调整路径。

```bash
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

## 从源码验证

在仓库根目录使用 Python 3.10 或更高版本运行以下命令。

```bash
python -m pip install -e . pytest
python -m pytest -q
weaverward dashboard --no-browser
```

最后一条命令会打印本机地址。手动打开该地址，按 Ctrl + C 停止服务。
