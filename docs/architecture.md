# Architecture

Current as of v0.5.0. The *why* behind each choice is in the ADRs (`docs/adr/`) and the
decision log (`docs/decisions.md`); this page says *what* each part does and where it
lives.

## The whiteboard version

```
   agent  ──►  gatehouse  ──►  MCP server
 (Claude Code)    │            (untrusted)
                  │
     ┌────────────┼──────────────┐
     ▼            ▼              ▼
  shared state  events  ──►  Sentinel rules  ──►  playbook ──► lock / kill
  (flow, pins,  (redacted)    (GH001–GH011)        (back to the shared state)
   controls)
```

1. **One gatehouse per MCP server.** The agent launches `gatehouse run -- <server>`
   instead of the server (or talks to `gatehouse serve` over HTTP). gatehouse starts the
   real server and sits on both pipes, so every message passes through it.
2. **Each message is checked in layers.** Is it well-formed? Is the tool the one you
   approved? What does the policy say? Do the content scanners find anything? Has the
   session already read untrusted input and private data (the Rule of Two)? The
   strictest answer wins.
3. **The processes share state on disk.** The mail server's gatehouse knows what the
   agent read through the web server's gatehouse, because both write to the same SQLite
   stores, keyed by the agent's session id.
4. **Every decision becomes an event.** Events are redacted before they're written, go
   to a JSONL file and optionally to Microsoft Sentinel, where eleven analytics rules
   run. A Sentinel incident can push a lock or kill signal back to the machine.

## Components

| Path | What it does | Pure? |
|---|---|---|
| `proxy/framing.py` | Strict JSON-RPC parsing: rejects duplicate keys, NaN, batches, invalid UTF-8, bad ids, oversized frames (D-005) | yes |
| `proxy/router.py` | Every decision: forward, filter, block, ask for approval, withhold, or answer itself | no (I/O through injected `send` callables) |
| `proxy/session.py` | What gatehouse knows about one upstream: inspected tool list, protocol era, grants, pending requests | data only |
| `proxy/stdio.py` · `proxy/http.py` | Transports: child process on pipes, or a Streamable HTTP reverse proxy (ADR-0003) | I/O |
| `proxy/modern.py` · `proxy/approval.py` | Asking the human: MRTR input rounds (2026-07-28, signed `requestState`, ADR-0004) or legacy elicitation | small I/O |
| `proxy/auth.py` | OAuth 2.1 / OIDC bearer-token validation for `serve` (ADR-0008) | I/O (JWKS) |
| `proxy/agent.py` | `AgentSessionId`: hash of host + agent PID + start time, so separate wrappers agree on a session without talking (D-015) | reads the process tree |
| `proxy/integrity.py` | Watches the policy file; a change is reported, never hot-loaded | small I/O |
| `policy/` | Hardened YAML loader; native engine (`engine.py`, the reference); Cedar compiler and engine (`cedar.py`); capability labels (`labels.py`); `prove.py` | engines yes |
| `inspect/` | Detectors (secrets, paths, commands, PII, injection, poisoning, invisible Unicode, provenance, self-protection, pinning) and `pipeline.py`, the one place they're wired to interception points | yes |
| `classify/` | Optional model classifiers (Prompt Guard 2, Prompt Shields, Ollama judge) under a latency budget, shadow by default (ADR-0007) | no |
| `state/pinstore.py` | Approved tool definitions, shared by every wrapper (lock file + atomic replace) | I/O |
| `state/flow.py` | Rule-of-Two labels and provenance fingerprints per agent session, grow-only SQLite (ADR-0005) | I/O |
| `state/control.py` | Kill switch file, circuit breaker, approval budget, quarantine, scoped grants (ADR-0006) | I/O |
| `events/` | `SecurityEvent` model, redaction, HMAC fingerprints, sinks (JSONL, stderr, Sentinel Logs Ingestion) | sinks do I/O |
| `control_queue.py` | `gatehouse listen`: polls the Azure Storage queue the Sentinel playbook writes to, and applies lock/kill signals | I/O |
| `hook.py` | Claude Code PreToolUse hook: refuses MCP calls to servers that don't run through gatehouse | reads config |
| `report.py` · `replay.py` · `tail*.py` · `learn.py` | Looking at what happened: HTML report, step-by-step replay, live view, least-privilege policy proposal | read-only |
| `client.py` | Small synchronous MCP client used by `pin`, `diff`, tests, the attack suite, the benchmark and the demos | I/O |

## The path of one tool call

Example: the agent calls `send_email` on the mail server.

**On the way in** (`Router._tool_call` → `_decide_call` → `_verdict`, in `proxy/router.py`):

1. **Framing.** `parse_frame` checks that the bytes are one strict JSON-RPC object.
   Anything ambiguous is dropped and reported: if gatehouse and the server could parse
   a message differently, the inspection means nothing.
2. **Response controls.** Kill switch engaged? Session locked by the circuit breaker?
   Either one blocks.
3. **Availability (pinning).** Was this tool in the last listing gatehouse inspected,
   approved and unchanged? A tool that was hidden, never pinned, or changed since
   (`list_changed`) is blocked.
4. **Policy.** `policy.decide` runs both engines, native and Cedar. The stricter
   answer wins and a disagreement is an event. With flow control on, the decision
   includes the Rule-of-Two check: the session's labels (from the flow store) plus this
   tool's labels.
5. **Detectors.** `scan_arguments` runs the pure argument detectors. With flow control
   on, provenance checks whether the arguments copy text from a private result the
   session read (also base64, hex and URL-encoded).
6. **Strictest wins.** Every layer contributes allow, require approval or block;
   `strictest()` picks the final one. `DecisionBasis` on the event records which layer
   decided.
7. **Approval, if needed.** A scoped grant can answer approvals the policy or the Rule
   of Two asked for (never one a detector asked for). Otherwise, within the approval
   budget, gatehouse asks the *human* through the client (MRTR or elicitation). The
   model never sees that prompt. No channel, a timeout, or "no" means block.
8. **Forward or refuse.** On allow, the tool's labels join the session's flow state
   *before* the call is forwarded, then the original bytes go to the server. On block,
   gatehouse answers the agent itself with a tool error and the server never sees it.

**On the way out** (`Router._tool_result`):

9. **Result detectors and classifiers.** Injection, exfiltration URLs, secrets.
   A flagged result can't be approved after the fact, so it's withheld and quarantined
   for `gatehouse review`.
10. **Flow updates.** A result with injected instructions adds `untrusted_input` to the
    session whatever the tool's labels say. A `private_data` result has its fingerprints
    recorded for provenance.
11. **Strikes.** High findings count toward the circuit breaker.

**At every step:** events (`tool.call`, `detection`, `flow.rule_of_two`, `tool.result`,
…) go through the emitter, which redacts them. Arguments are never logged, only their
names, size and an HMAC.

## Interception points

| Direction | Message | What happens |
|---|---|---|
| client → server | `initialize` (2024-11-05 … 2025-11-25) | Versions checked; the era latches when it succeeds (ADR-0002) |
| client → server | `server/discover` (2026-07-28) | Forwarded and its result inspected: version filter, instructions scan, `ttlMs` cap, downgrade pinning |
| client → server | `tools/call` | The path above |
| server → client | `tools/list` result | Duplicate and look-alike names, pin check (strict / TOFU / off), poisoning and cross-tool references. Filtered tools are removed; an unchanged listing is forwarded byte for byte |
| server → client | `notifications/tools/list_changed` | Tool list marked stale: calls blocked until the client lists again |
| server → client | `tools/call` result | Steps 9–11 above |
| server → client | `input_required` (MRTR) / legacy sampling and elicitation | Inspected; user answers scanned for secrets; modern servers may not send requests on stdio |
| both | anything else | Forwarded unchanged (message-level proxy: unknown methods and fields survive) |

## Shared state

Three stores under the state directory, shared by every gatehouse on the machine:

| Store | Holds | Concurrency |
|---|---|---|
| `pins.json` | Approved tool definitions per server | Lock file + atomic `os.replace` (D-010) |
| `flow.sqlite3` | Per session: capability labels, provenance fingerprints (never text) | Grow-only `INSERT OR IGNORE`, so no update can be lost (ADR-0005) |
| `control.sqlite3` + `KILL` | Strikes, locks, budget, quarantine, grants; the kill switch is a plain file | `BEGIN IMMEDIATE` for counters and single-use operations (ADR-0006) |

If a store can't be read, gatehouse assumes the worst: every label held, every tool
hidden, the kill switch engaged.

## Design rules

- **Stdout carries only MCP frames.** `sys.stdout` is redirected to stderr at startup,
  and ruff's T20 rule bans `print`.
- **Fail closed** (ADR-0001). The one fail-open path, telemetry loss, emits
  `gatehouse.fail_open` on the sinks that still work.
- **Redact before logging.** The emitter is the only way to a sink, and it redacts.
- **Detectors and policy engines are pure functions** over size-bounded input with
  linear-time regexes.
- **No MCP SDK at runtime** (D-002). gatehouse parses JSON-RPC itself, so it sees
  exactly the bytes it forwards. The SDK is a dev dependency for interop tests.
