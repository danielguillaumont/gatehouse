# gatehouse plugin for Claude Code

- **PreToolUse failsafe:** every MCP tool call is checked. It goes ahead only if the server's
  entry in `.mcp.json` or `~/.claude.json` runs through `gatehouse run`, or the server
  is listed in `GATEHOUSE_HOOK_ALLOW`. Anything else is blocked, and the reason is shown.
  That includes a server added by hand after `gatehouse init`, plugin-bundled servers
  and claude.ai connectors.
- **`/gatehouse:init`** shows the wrapping plan (`gatehouse init`). You apply it yourself
  with `! gatehouse init --write`.
- **`/gatehouse:status`** shows the kill switch, locks, quarantine and grants.
- **`/gatehouse:review`** lists withheld results. Releasing one is your decision,
  made in your own prompt, never the model's.

## Install

gatehouse must be on `PATH`, because the hook runs it directly, without a shell:

```sh
uv tool install git+https://github.com/danielguillaumont/gatehouse
claude plugin marketplace add danielguillaumont/gatehouse
claude plugin install gatehouse@gatehouse
```

Needs Claude Code 2.1.295 or later (`onFailure: block`). If the hook can't start, for
example because gatehouse isn't installed, MCP calls are blocked, not allowed.

To let a server run unwrapped, for example a claude.ai connector you trust, set the
variable in your Claude Code settings `env`:

```json
{ "env": { "GATEHOUSE_HOOK_ALLOW": "claude_ai_*,my-local-tool" } }
```

Names are compared the way Claude Code writes them in tool names: characters other
than letters, digits, `_` and `-` become `_`.
