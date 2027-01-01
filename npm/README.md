# WeaverWard · npm launcher

[Dashboard](https://github.com/VulnDreamer/WeaverWard#open-the-dashboard) · [简体中文](https://github.com/VulnDreamer/WeaverWard/blob/main/README.zh-CN.md) · [Python engine](https://pypi.org/project/weaverward/0.5.0/)

Review MCP tools, configurations and agent instructions on your computer. Start with the built-in email approval example, then compare your own snapshots.

```sh
npx weaverward@0.5.0 dashboard
```

Use Node.js 14+ and Python 3.10+. The launcher looks for the matching Python module first, then tries `uvx` and `pipx`. If neither runner is available, install the engine with `python -m pip install weaverward==0.5.0`. Initial package downloads may require a connection. Audits run locally.

## CLI examples

Run these from a directory containing your own MCP configuration. The second command writes a SARIF file.

```sh
npx weaverward@0.5.0 scan ./mcp.json
npx weaverward@0.5.0 scan . --strict --no-ignore --sarif-output audit.sarif
```

The launcher forwards exit codes. By default, a high or critical finding returns 1. Input errors and incomplete strict scans return 2. Review names, paths and matched text before sharing reports.

## 中文说明

使用上面的 `dashboard` 命令打开本机权限仪表盘。选择「变更前」和「变更后」查看邮件外发策略的影响。npm 启动器需要同版本的 Python 引擎，可通过 `uvx`、`pipx` 或手动安装获取。手动保存的审查历史只保留最近 30 条时间、评分和计数。分享导出报告前请检查其中的工具名称和路径。
