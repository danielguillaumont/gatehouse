---
description: Show which MCP servers gatehouse would wrap in this project and your user config
allowed-tools: Bash(gatehouse init)
---

!`gatehouse init`

Above is gatehouse's plan for this machine's MCP configs (Claude Code, Cursor, VS Code).
Nothing has been changed yet. Explain the plan briefly:
- which servers would be wrapped;
- which are remote (gatehouse can't wrap those by rewriting the config);
- which files were skipped.

To apply it, the user runs `! gatehouse init --write` and then restarts Claude Code,
because a running Claude Code may rewrite `~/.claude.json`. To undo it, they run
`! gatehouse init --restore`. Don't run either command yourself.
