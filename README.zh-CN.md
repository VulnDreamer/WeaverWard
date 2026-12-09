# WeaverWard

**本地优先、零上传、可解释的 AI Agent 工具安全审计器 —— 扫描 MCP 配置、Skill 与危险能力组合。**

[English](README.md)

AI Agent 会把工具描述、Skill 和 MCP 服务器配置当作可信指令加载。一段被投毒的
工具描述，就可能诱导 Agent 读取凭据文件并外发——甚至在工具被调用之前就已触发。
WeaverWard 在**本地**审计这层攻击面：你扫描的任何内容都不会离开你的机器。

## 检查什么

| 规则族 | 覆盖 |
|---|---|
| `INJ-*` | 工具/参数描述与 Skill 中的提示注入话术（中英双语） |
| `PERM-*` | 危险权限：任意文件访问、Shell 执行、网络外发、凭据目录 |
| `CFG-*` | 配置风险：明文密钥、远程服务器无认证、`npx -y` 未固定版本、命令注入面 |
| `NAME-*` | 工具名遮蔽与跨服务器仿冒同名 |
| `FLOW-*` | **危险能力组合**：单个看都合理、拼起来构成外传链的工具组合（敏感源 → 执行 → 外发） |

每条发现都带规则 ID、证据片段、风险等级和修复建议，不搞黑盒判定。

## 快速开始

尚未发布到 PyPI，先从 GitHub 安装：

```bash
pipx install git+https://github.com/VulnDreamer/WeaverWard.git
weaverward scan .              # 审计项目里的 MCP 配置与 Skill
weaverward scan ~/.cursor/mcp.json
weaverward scan . --format markdown --output report.md

# 或免安装直接运行：
uvx --from git+https://github.com/VulnDreamer/WeaverWard.git weaverward scan .
```

也可以作为 Agent Skill 使用（仓库自带 [`SKILL.md`](SKILL.md)，让 Agent
自查自己的工具面），或在 CI 里用 GitHub Action
（`uses: VulnDreamer/WeaverWard@main`，输出 SARIF 接入 GitHub Code
Scanning），细节见[英文 README](README.md)。

## 设计原则

- **零上传**：规则引擎全离线运行，安全工具不该把你的配置送上别人的服务器。
- **可解释**：确定性规则 + 可见证据，相同输入相同结论。
- **看组合**：风险藏在能力如何拼装，而不只是单个工具。
- **双语**：中英注入话术规则与双语报告。

## 状态

v0.2.0。五类规则已全部上线——`CFG-*`、`INJ-*`、`PERM-*`、`NAME-*` 与
`FLOW-*` 能力组合图，见[规则目录](docs/rules.md)。提供 CLI、Agent Skill
（`SKILL.md`）与带 SARIF 输出的 GitHub Action，CI 覆盖 Python 3.10 与
3.12。PyPI 发布在计划中，在此之前请按上面的方式从 GitHub 安装。

## 许可证

MIT
