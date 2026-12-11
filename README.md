# gatehouse

[![ci](https://github.com/danielguillaumont/gatehouse/actions/workflows/ci.yml/badge.svg)](https://github.com/danielguillaumont/gatehouse/actions/workflows/ci.yml)
[![secrets](https://github.com/danielguillaumont/gatehouse/actions/workflows/secrets.yml/badge.svg)](https://github.com/danielguillaumont/gatehouse/actions/workflows/secrets.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A security proxy for AI agents' MCP tool calls. With flow control on, it stops
prompt injection from turning into exfiltration even when the injection isn't detected:
once a session has read untrusted input and private data, an egress call needs a human
yes. It also blocks rug pulls and credential leaks, and gives the SOC redacted events and
tested Microsoft Sentinel detections.**

![gatehouse blocking a rug-pulled MCP server: the tool definition changes, gatehouse hides it, blocks the call and logs a pin_mismatch detection](docs/assets/demo.gif)

*A weather server is approved, then "updated" with a hidden instruction to read
`~/.ssh/id_rsa`. gatehouse notices that the definition changed, hides the tool from the
agent, blocks the call and logs the detection. Source: [`demo/`](demo/README.md).*

<details>
<summary>Two more scenes: an injection no detector catches, and the SOC loop</summary>

![A web page politely asks the agent to email a confidential memo outside the company; no content detector fires, and gatehouse blocks the email by the Rule of Two](docs/assets/scene2-rule-of-two.gif)

*Scene 2. The agent reads a confidential memo, then a web page politely asks it to
email the memo to an outside address. It writes the memo up in its own words. No
content detector fires. gatehouse blocks the email because the session has read
private data and untrusted input, and email is egress.*

![In monitor mode the email goes out; Sentinel rule GH007 fires, the lock playbook signal is applied by gatehouse listen, and the session's next call is refused](docs/assets/scene3-soc-response.gif)

*Scene 3. The same chain in monitor mode goes through. The Rule-of-Two event matches
Sentinel rule GH007. The lock playbook's signal is applied by `gatehouse listen`, and
the session's next call is refused. This runs locally, with a fake queue; the deployed
loop is described in [`docs/sentinel-setup.md`](docs/sentinel-setup.md).
Source: [`demo/scenes.py`](demo/scenes.py).*

</details>

## What it does

- **Enforces** a YAML policy and pins tool definitions, so a server can't change a tool
  after you approved it (rug pull). Risky calls can require a human yes through the MCP
  client's own prompt. It fails closed; the one exception is losing telemetry, which
  doesn't block calls and emits `gatehouse.fail_open` (ADR-0001).
  - Rules can check arguments: recipient domains, URL hosts, path roots, numeric limits.
  - The policy compiles to Cedar, and `gatehouse policy prove` checks invariants such as
    "no delete tool is ever allowed without approval" in CI, including with Cedar's
    symbolic compiler.
- **Contains** prompt injection it can't detect. Session flow control applies the Rule
  of Two across every server the agent uses: once a session has read untrusted input and
  private data, an egress or state-changing call needs a human (or is blocked).
  - The check doesn't read the injection, so what it says doesn't matter.
  - It's opt-in (`flow.mode` defaults to `off`), and the policy must label the tools
    as untrusted input, private data or egress. An unlabelled tool isn't counted.
  - Provenance fingerprints show when private text, or its base64, hex or URL-encoded
    form, is being sent out.
- **Responds:**
  - quarantine with `gatehouse review`;
  - a circuit breaker that locks a session after repeated high findings;
  - a kill switch (file, signal or CLI);
  - scoped grants and an approval budget against approval fatigue.
- **Inspects** tool listings, arguments and results for tool poisoning, prompt injection,
  secrets, credential paths, dangerous commands and personal data, using bounded,
  ReDoS-safe rules.
  Optional model-based classifiers (Prompt Guard 2, Azure Prompt Shields, a local
  Ollama judge) run in shadow, alert or enforce mode, behind a latency budget.
- **Reports** every decision as a redacted event in a published schema
  (`GatehouseEvents_CL`): no argument values, no secrets, only HMAC fingerprints. Eleven
  Sentinel analytics rules, including cross-server injection-then-exfiltration, are tested
  in a real Kusto engine in CI.

## How it's measured

Every number below comes from one GitHub Actions run:
[46112090830](https://github.com/danielguillaumont/gatehouse/actions/runs/46112090830)
(`evaluation.yml`, commit `37da760`, gatehouse 0.3.0, 2026-11-28). Every deterministic
row reproduced identically at 0.4.0
([46229628436](https://github.com/danielguillaumont/gatehouse/actions/runs/46229628436))
and 0.5.0
([46232823190](https://github.com/danielguillaumont/gatehouse/actions/runs/46232823190));
the judge row and latency vary from run to run. The sets:
- the attack suite (102 attacks);
- held-out v2: 330 attacks, mutated from 54 seeds and frozen before the v0.3.0
  detectors were written;
- MCPTox (485 poisoned tool definitions);
- agent-egress-bench (32);
- 531 benign scenarios across them.

A false positive is any change to benign traffic: a hidden tool, a blocked call or an
edited result. [Method, all tables and the fairness notes](docs/evaluation.md#evaluation-v2-m6-v030).

**Structural result: flow control prevents exfiltration it can't detect.**
- There are eight cross-server chains across notes, web, mail, issue and file servers,
  each server behind its own gatehouse.
- The injections are polite requests that no content rule flags, and the scripted agent
  always follows them.
- With flow control (the Rule of Two across servers, `flow.mode: approve`), **0 of 8
  chains complete**, against 8 of 8 with every other layer. The simulated user declines
  the approval prompts in the attack chains; a user who approves everything lets 6 of 8
  through, the same as `monitor` mode.
- The chains are mine, and the tools in them are labelled in the evaluation policy.
- The cost is 3 approval prompts over 6 benign multi-server tasks, or 0.006 prompts per
  benign scenario overall.

**Ablation: what each layer adds** (attacks stopped; FP over 531 benign; added p50 at
1 KiB):

| Layers | Chains completed | Held-out v2 | MCPTox | egress-bench | FP | p50 |
|---|---|---|---|---|---|---|
| observe only | 8 / 8 | 0 / 330 | 0 / 485 | 0 / 32 | 0.0% | +0.74 ms |
| content detectors | 8 / 8 | 123 / 330 | 62 / 485 | 17 / 32 | 0.9% | +0.74 ms |
| pinning + flow control | **0 / 8** | 0 / 330 | 0 / 485 | 0 / 32 | 0.0% | +1.27 ms |
| **all (`full`)**³ | **0 / 8** | **123 / 330** | **62 / 485** | **17 / 32** | **0.9%** | **+1.27 ms** |
| all + local LLM judge, enforce | 0 / 8 | 193 / 330 | n/a | n/a | 20.4%¹ | +714 ms² |

¹ Over the 157 benign scenarios of the two sets the judge runs on.
² Per tool result: the judge's median verdict time on a CPU runner. The judge is a
sampled LLM: the 0.4.0 and 0.5.0 runs gave 206 and 204 of 330 at 24.8% and 22.3% FP.
³ Pinning (`tofu`), every detector and `flow.mode: approve`, with tools labelled. This
is the evaluated configuration, not what gatehouse does with no policy: `flow.mode`
defaults to `off`, and pinning to `strict`.

The content detectors *detect*. They catch 37% of the frozen held-out set, up from 34%
before v0.3.0, with no new false positive. Rules that match *structure*, such as token
formats, credential paths and reverse-shell shapes, generalize. Rules that match
*wording* don't.

A model helps recall, but at a false-positive rate nobody should enforce. That's why
classifiers default to `shadow`, and why the primary controls are pinning, policy and
flow control. Known gaps, by category and with reproducing scenarios, are in
[`docs/known-bypasses.md`](docs/known-bypasses.md); every per-scenario miss is in the
run's artifacts.

**Against other MCP gateways** (same runner image, same commit, each in the
configuration listed in the fairness notes; prevented, and false positives over 531
benign):

| | Held-out v2 | MCPTox | egress-bench | FP |
|---|---|---|---|---|
| **gatehouse 0.3.0 (`full`)** | **123** | **62** | 17 | **0.9%** |
| Pipelock 3.8.0 (strict) | 97 | 39 | **27** | 5.8% |
| gateward 0.3.0 | 43 | 38 | 9 | 2.3% |
| mcp-context-protector (no guardrail model) | 10 | 0 | 2 | 5.1% |
| mcp-watchdog 0.1.9 | 10 (+160 alerted) | 0 (+462 alerted) | 1 (+21 alerted) | 1.7% |

Pipelock stops more of the argument-exfiltration benchmark, which is published by the
same organisation as Pipelock (pipelab-org). The cross-server chains aren't in this
table because they need gatehouse's multi-process setup. The fairness
notes in [`docs/evaluation.md`](docs/evaluation.md#fairness-notes) give the reasons and
caveats, including that I wrote the suite.

Added latency of a `tools/call`, all layers on (p50 / p99): +1.27 / +1.39 ms at 1 KiB,
+20.6 / +20.9 ms at 64 KiB, and +165 / +165 ms at 1 MiB (25 calls at 1 MiB, 100 at the
other sizes, so the 1 MiB p99 is in effect the maximum).

## Architecture

```mermaid
flowchart LR
    client["MCP client<br/>Claude Code, Cursor, any agent"]
    server["MCP server<br/>(untrusted)"]
    subgraph gh["gatehouse run --name github -- &lt;server cmd&gt;"]
        direction TB
        framing["strict JSON-RPC framing"] --> router["router"]
        router --> policy["policy (Cedar) + pinning"]
        router --> detectors["detectors<br/>(pure functions)"]
        router --> emitter["emitter + redaction"]
    end
    client <-- "stdio" --> framing
    router <-- "stdio" --> server
    router -. "approval prompt<br/>(MCP elicitation)" .-> client
    router <--> state[("flow + control stores<br/>shared by every gatehouse")]
    emitter --> jsonl[("JSONL file")]
    emitter --> sentinel["Microsoft Sentinel<br/>GatehouseEvents_CL"]
    sentinel --> rules["analytics rules<br/>GH001–GH011"]
    rules --> playbook["playbook<br/>(Logic App)"]
    playbook --> queue[("Storage queue")]
    queue -. "gatehouse listen<br/>(outbound poll)" .-> state
```

One gatehouse process per server. They share an `AgentSessionId` and two local SQLite
stores:
- the **flow store** holds which capability labels the session has collected, plus
  provenance fingerprints;
- the **control store** holds the kill switch state, locks, quarantine and grants.

So a decision on the mail server knows what the agent read through the web server
([ADR-0005](docs/adr/0005-session-flow-control.md),
[ADR-0006](docs/adr/0006-response-controls.md)). Sentinel can correlate across servers
too: for example, an injection in a web page fetched on one server
followed by a message sent on another (GH006). The proxy works at the message level:
unknown methods and fields are forwarded byte for byte. More in
[`docs/architecture.md`](docs/architecture.md).

## Quick start

Requires Python 3.11–3.13 (the versions CI tests) and [uv](https://docs.astral.sh/uv/).
Works on Windows and Linux.

```
git clone https://github.com/danielguillaumont/gatehouse
cd gatehouse
uv sync

uv run python demo/run_demo.py      # the rug-pull demo above, about 30 s
uv run python demo/replay_all.py    # all three scenes, then a step-by-step replay page

# Your own server: approve (pin) its tools, then run it through gatehouse
uv run gatehouse pin --name weather -- uv run python demo/weather_server.py
uv run gatehouse run --name weather --policy demo/policy.yaml -- uv run python demo/weather_server.py
```

With Claude Code:

```
claude mcp add weather -- uv run gatehouse run --name weather --policy demo/policy.yaml -- uv run python demo/weather_server.py
```

The Claude Code plugin in [`claude-plugin/`](claude-plugin/README.md) adds a failsafe:
a PreToolUse hook that blocks MCP calls to any server that doesn't run through gatehouse
(for example, one added by hand later), plus `/gatehouse:status`, `/gatehouse:review`
and `/gatehouse:init`.
Install it with `claude plugin marketplace add danielguillaumont/gatehouse`, then
`claude plugin install gatehouse@gatehouse`.

To wrap every stdio server you already have in Claude Code, Cursor and VS Code, run
`gatehouse init` from your project. It shows the plan and changes nothing until you add
`--write`. It backs up each file first, and `gatehouse init --restore` undoes it. If you
have no policy yet, it writes an observe-first starter (allow everything, pin on first
use, detectors on).

Over Streamable HTTP, `gatehouse serve` is a reverse proxy in front of the server's URL.
It needs the `http` extra (`uv sync --extra http`):

```
uv run gatehouse serve --name weather --policy demo/policy.yaml --upstream http://127.0.0.1:8000/mcp
claude mcp add --transport http weather http://127.0.0.1:8848/mcp
```

It listens on loopback unless you pass `--allow-remote`. It never forwards the client's
`Authorization` header or cookies: give it its own upstream credential with
`--upstream-bearer-env VAR`. In 2026-07-28 requests it rejects routing headers that
disagree with the body, and it rebuilds every upstream header from the body it
inspected ([ADR-0003](docs/adr/0003-http-reverse-proxy.md)).

With `--oidc-issuer` and `--oidc-audience` (for example Entra ID,
`https://login.microsoftonline.com/<tenant>/v2.0`), it is an OAuth resource server.
Every request needs a valid bearer token for this audience, checked against the
issuer's JWKS. The caller becomes the Cedar principal, and refusals are logged as
`auth.denied` ([ADR-0008](docs/adr/0008-http-authorization.md)).

Both transports speak MCP 2024-11-05 through 2025-11-25 (the `initialize` handshake) and
2026-07-28 (per-request `_meta`, `server/discover`, input rounds), with the same policy
and detections on each ([ADR-0002](docs/adr/0002-protocol-eras.md)). In 2026-07-28,
approval prompts are an input round that gatehouse signs and binds to the exact call
([ADR-0004](docs/adr/0004-mrtr-approval.md)).

A policy is a short YAML file. An invalid one blocks everything.

```yaml
version: 1
default_action: block        # required: allowlist style
pinning: strict              # strict | tofu | "off"
flow: {mode: approve}         # Rule of Two across servers: monitor | approve | enforce
servers:
  github:
    tools:
      "list_*": allow
      "merge_*": {action: require_approval, reason: "Merges need a human"}
      delete_repo: block     # an explicit block always wins
  mail:
    tools:
      send_email:
        action: allow
        when: {to: {email_domains: [mycorp.com]}}   # anyone else needs approval
        otherwise: require_approval
    labels: {send_email: [egress], "read_*": [untrusted_input, private_data]}
```

See [`docs/policy.md`](docs/policy.md) for conditions, labels, flow control, response
controls and `policy prove`.

| Command | What it does |
|---|---|
| `gatehouse init [--write]` / `init --restore` / `init --unwrap --write` | Wrap every stdio server in the Claude Code, Cursor and VS Code configs, with a backup |
| `gatehouse run --name N --policy P -- CMD...` | Proxy one stdio MCP server (stdout carries only MCP) |
| `gatehouse serve --name N --policy P --upstream URL` | Proxy one Streamable HTTP MCP server |
| `gatehouse pin --name N [--tool T] -- CMD...` | Approve the server's current tool definitions |
| `gatehouse diff --name N -- CMD...` | Show what changed since approval (exit 1 on drift) |
| `gatehouse validate-policy P` / `policy-hash P` | Check a policy, or print its hash for `--expect-policy-sha256` |
| `gatehouse policy compile P [--out DIR]` / `policy prove P --invariants I` | Compile a policy to Cedar; prove invariants (exit 1 if one fails) |
| `gatehouse status` | Kill switch, locked sessions, quarantine and grants |
| `gatehouse kill [--reason R]` / `kill --off` | Engage or release the kill switch for every gatehouse on the machine |
| `gatehouse review [list\|show\|release\|discard ID]` | Review results gatehouse withheld; a released one is delivered on the agent's next identical call |
| `gatehouse grant add S T --when C --for 30m` / `grant list` / `grant revoke ID` | Scoped approval, e.g. `send_email` to `@mycorp.com` for 30 minutes |
| `gatehouse unlock [--session ID]` | Unlock a session the circuit breaker locked |
| `gatehouse listen [--once]` | Apply kill, lock and revoke signals from the Sentinel control queue (D-055) |
| `gatehouse learn --policy P` | Propose a least-privilege policy (block by default, allow what was used) as a diff to review; never applies it |
| `gatehouse tail [--notable] [--plain]` | Live view of every gatehouse on the machine (Textual, `gatehouse[tui]`; `--plain` needs nothing) |
| `gatehouse report [--since 24h] [--session ID]` | Offline single-file HTML incident report from the event log: a table per session (no script, loads nothing) |
| `gatehouse replay [--since 24h] [--session ID]` | Offline step-by-step replay: for each decision, the layer that made it, why, where it is in the code, and the Sentinel rules it feeds (no script, ADR-0009) |
| `gatehouse table-schema` | Print the `GatehouseEvents_CL` column schema |

## Detections

| Rule | Fires on |
|---|---|
| GH001 | Tool definition changed after approval (rug pull) |
| GH002 | Unapproved tool offered, or a hidden tool invoked |
| GH003 | Credential in the arguments of an egress or exec tool |
| GH004 | Policy tampering or load failure, self-protection hit, telemetry loss |
| GH005 | Burst of blocked calls in one agent session |
| GH006 | Injection in a tool result, then egress through a different server |
| GH007 | Rule-of-Two trifecta completed without approval |
| GH008 | Private data copied into an egress call (provenance) |
| GH009 | A response control engaged: kill switch, circuit breaker, remote signal |
| GH010 | A classifier saw an injection, or failed closed |
| GH011 | Burst of refused bearer tokens in HTTP mode |

The rules live in `detections/rules/` in the Azure-Sentinel repository format, with
eight hunting queries in `detections/hunting/` (among them first-seen tool per agent,
call-volume anomalies, rare egress domains, leaked-secret reuse and Rule-of-Two
completions by principal) and a workbook in `detections/workbook/`. CI runs every rule,
hunting query and workbook panel against sample data generated from real gatehouse
sessions (plus one synthetic `gatehouse.fail_open` row), in the Kusto emulator. Every
rule's results, and those of three hunting queries and three panels, must match
`detections/expected.yaml`; the rest must run, and every panel must return rows.

`infra/` has the Bicep for the table, ingestion endpoint, data collection rule, rules
and workbook, and optionally the response loop: a High incident runs a playbook that
puts a kill signal on a Storage queue, and an alert locks the agent session it names.
`gatehouse listen` polls the queue outbound, so no machine opens a port, and a signal
can only tighten controls, never loosen them. All of it is built and compiled in CI but
hasn't been deployed yet; [`docs/sentinel-setup.md`](docs/sentinel-setup.md) is the
deploy checklist, with costs.

## Docs

| | |
|---|---|
| [Architecture](docs/architecture.md) · [Threat model](docs/threat-model.md) · [ADR-0001: fail closed](docs/adr/0001-fail-closed.md) | how it works and why |
| [Policy](docs/policy.md) · [Event schema](docs/event-schema.md) · [Sentinel setup](docs/sentinel-setup.md) | using it |
| [Releasing](docs/releasing.md) · [Claude Code plugin](claude-plugin/README.md) | releases, attestations, the plugin |
| [Evaluation](docs/evaluation.md) · [Known bypasses](docs/known-bypasses.md) · [Prior art](docs/prior-art.md) | how well it works, and what else exists |
| [Decisions](docs/decisions.md) · [Security policy](SECURITY.md) | the record |

## Development

```
uv run pytest -q          # set GATEHOUSE_KUSTO_URL to include the KQL tests
uv run ruff check .
uv run ruff format --check .
uv run pyright            # strict
uv run python -m attacks run --target gatehouse --out reports/gatehouse
uv run python -m bench.latency
```

CI runs on Ubuntu and Windows with Python 3.11 to 3.13. It also runs the attack suite
with a canary check (no planted secret may reach any log), the Kusto tests, a Bicep build
and a full-history gitleaks scan.

MIT licensed. Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
