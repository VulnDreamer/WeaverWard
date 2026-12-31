# WeaverWard

Review MCP permissions and compare inventories locally. Run `npx weaverward@0.5.0 dashboard`
or `npx weaverward@0.5.0 scan ./mcp.json`. The dashboard opens on loopback.
Only save a history entry if you want its numeric summary kept on this computer.
Exported reports include tool names. Review them before sharing.

This Node launcher uses an installed Python 3.10+ package of the same version,
or fetches that exact version from PyPI through uvx or pipx.
Install one of those runners or run `python -m pip install weaverward==0.5.0`.
Package installation may require network access. Audits run offline.

[Source and documentation](https://github.com/VulnDreamer/WeaverWard)
