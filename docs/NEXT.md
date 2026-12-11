# Status and next steps

Last updated **2026-12-11** (v0.5.1 released: `gatehouse replay` and the architecture
rewrite, see "After v0.5.0" below. What's left from the roadmap needs the owner).

## Status

MVP, M2, the Sentinel integration and the M3 evaluation are complete.

- `uv run pytest -q` passes. There's 1 expected xfail: the Cyrillic look-alike gap in
  *policy name matching*, which the M2 confusable-name detector covers. There's 1 skip:
  the Kusto test, which runs only when `GATEHOUSE_KUSTO_URL` is set.
- ruff and pyright (strict) are clean.
- CI jobs (all green on `main`; a superseded main run is no longer cancelled, which
  had turned the badge red, D-064):
  - lint
  - tests (ubuntu and windows × Python 3.11, 3.12, 3.13; D-064)
  - attack suite + benchmark
  - detections (Kusto emulator)
  - infra (Bicep compile)
  - gitleaks (full history)
  - quickstart (the README quick start from a fresh clone: bash on ubuntu, Windows
    PowerShell 5.1 on windows; D-066)
  - links (lychee over every Markdown file: relative links, anchors and external
    URLs; on doc changes and weekly)
  - conformance (official MCP suite, direct vs through `gatehouse serve`; on proxy
    changes and weekly)

## v2 progress

### M4 → v0.2.0-alpha (done)

Built against MCP 2026-07-28 (spec commit `fdc75bd`, D-035). Claims in the v2 plan were
checked against primary sources first (`docs/research/landscape-2026-11.md`, D-037,
D-038).

Done:
- **stdio, both protocol eras** (D-036). Era latching; `server/discover` is inspected
  (version filter, instructions scan, ttl cap, downgrade pinning). `resultType` is
  validated. MRTR input requests and legacy server requests are inspected, and user
  answers are scanned for secrets. MRTR approval uses a signed, single-use
  `requestState`. gatehouse lists tools itself before a stateless call. Filtered
  listings become `cacheScope: private`, and subscription notifications are checked.
- **SDK interop** (`mcp` 2.3.0, `tests/integration/test_sdk_modern.py`):
  - `mode="auto"` negotiates 2026-07-28 through gatehouse;
  - legacy mode still works;
  - MRTR approval works with the stock SDK client.
- **Attack suite** (`attacks/scenarios/protocol_2026.yaml`, milestone `m4`): 9 attacks
  (downgrade ×2, MRTR phishing ×3, sampling injection, undeclared capability,
  public-cache rug pull, discover instructions) succeed without a proxy and are all
  prevented by gatehouse. All 6 benign twins pass. The v0.1 scenarios are unchanged.

- **Streamable HTTP** (`gatehouse serve`, D-039, ADR-0003):
  - header/body consistency (-32020) and x-mcp-header enforcement;
  - upstream headers rebuilt from the inspected body, no token passthrough;
  - gatehouse-issued legacy session ids, Origin/Host checks, loopback by default;
  - gatehouse resumes closed upstream SSE streams itself.
- **HTTP scenarios** (`python -m attacks http`): all 6 attacks are prevented and both
  benign twins pass.
- **Acceptance** (`docs/evaluation.md#protocol-fidelity-m4`):
  - the official conformance suite passes through gatehouse on both wires (33/33 at
    2025-11-25, 40/40 at 2026-07-28), the same as direct;
  - Claude Code 2.1.332 works through gatehouse with a dual-era stdio server, a
    legacy-only stdio server and an HTTP server;
  - the v0.1 suite is unchanged.
- **Bugs those runs found, all fixed:**
  - era latching on a pipelined `initialize`;
  - approval state not bound to the server;
  - five HTTP divergences (listed in evaluation.md).
- **Docs:**
  - ADR-0002 (eras), ADR-0003 (HTTP), ADR-0004 (MRTR approval);
  - `docs/research/mcp-2026-intermediary-security.md`;
  - README.

### M5 → v0.2.0 (done)

Done:
1. **Policy engine v2** (`6cc11ff`, `825ed0a`, `b8e20c7`; D-040, D-041):
   - a `PolicyEngine` interface with Cedar (`cedarpy` 4.12.2) behind it. YAML compiles
     to Cedar, which is checked against the native reference on every decision and
     fails strict on any disagreement;
   - argument conditions;
   - capability labels;
   - `gatehouse policy compile` (schema and entities from pins) and `gatehouse policy
     prove`: a bounded check, plus Cedar `symcc` with cvc5 1.3.1 in the Linux CI job
     `policy-prove`. A deliberately broken policy fails it. symcc found a real gap
     (`mail/read_delete`) that the bounded check missed.
2. **Session flow control** (`6fd152e`; ADR-0005, D-042):
   - a SQLite WAL store keyed by `AgentSessionId`, with no lost updates across 48
     writer processes;
   - Rule-of-Two modes `monitor`, `approve` and `enforce`, emitting
     `flow.rule_of_two`;
   - fails closed on read and on write.
3. **Provenance** (`0310d45`; D-043):
   - winnowed, keyed span fingerprints of `private_data` results, checked against
     egress arguments, including their base64, hex and percent decodings;
   - emits `flow.provenance_match`;
   - does not catch paraphrases.

4. **Response controls** (`b1010a6`; ADR-0006, D-044):
   - kill switch (the `<state dir>/KILL` file, `gatehouse kill`, SIGUSR1);
   - circuit breaker (`gatehouse unlock`);
   - quarantine with `gatehouse review` (release is replayed on the identical call);
   - scoped grants (`gatehouse grant`), which answer policy and Rule-of-Two approvals
     only;
   - approval budget;
   - a self-protection rule against agents running these commands.
5. **Approval channels:** MRTR, then legacy elicitation, then block. This was already
   built in M4 and is documented in `docs/policy.md`.
6. **`flow.*` scenarios** (`21eeb08`; D-045): eight chains and six benign tasks, each
   server behind its own gatehouse process; `python -m attacks flow` runs them in CI.

Acceptance, all from GitHub Actions run
[46101039038](https://github.com/danielguillaumont/gatehouse/actions/runs/46101039038)
(commit `e5d7b7c`):
- **0/8 chains complete in approve and in enforce.** Monitor lets 6/8 through.
- **The README reports approvals per benign task:** 0.50 in approve mode.
- **No v0.1 regressions:** mvp 19/19, m2 34/35 plus 1 detected, held-out 6/18, m4 9/9.
- **`policy prove` fails CI on a broken policy:** the `policy-prove` job expects exit 1
  on `tests/policy/fixtures/policy-flow-broken.yaml`.
- **Latency, 1 KiB p95:** +1.98 ms with Cedar, +2.67 ms with flow control.

### M6 → v0.3.0 (done)

Evaluation first, then detectors. Heavy runs go in GitHub Actions, not locally.

Done:
1. **Held-out v2** (`fcd1a58`; D-046): 54 seeds (34 attack, 20 benign) put through 22 mutation operators,
   including frozen LLM paraphrases and translations. That gives 330 attacks and 119
   benign. It was frozen and hashed (`attacks/heldout2/MANIFEST.json`, checked in CI)
   before any M6 detector work.
2. **External corpora** (D-047): MCPTox (485 attacks, 362 benign) and agent-egress-bench
   (32 attacks, 12 benign). Both are fetched at pinned commits, hash-verified and
   converted, and never committed.
3. **Benign corpus:** 522 benign scenarios over the four sets.
4. **Ablation** (D-048): six layer combinations, plus `judge` (D-053), with one
   workflow for all tables (`evaluation.yml`, collated by `attacks.evaluate`).
5. **Competitors** (D-051, D-053):
   - gateward 0.3.0, mcp-watchdog 0.1.9, Pipelock 3.8.0 (strict) and
     mcp-context-protector `05e56c1`, invocations checked against their source;
   - listings compared up to no-op schema keywords.
6. **Detectors:**
   - per-rule severity overrides (`856504e`; D-049);
   - classifiers behind one async interface (`657fb6f`; ADR-0007, D-050): Prompt
     Guard 2 (ONNX), Prompt Shields and the Ollama judge, each in enforce, alert or
     shadow mode;
   - the NEXT.md rule fixes (`5d19af8`; D-052).

Baseline before the detectors (run
[46106751618](https://github.com/danielguillaumont/gatehouse/actions/runs/46106751618),
commit `1e28862`): `full` prevented 112/330 of held-out v2 and completed 0/8 chains, with
1.0% FP.

**Released as [v0.3.0](https://github.com/danielguillaumont/gatehouse/releases/tag/v0.3.0)**,
tagged at the evaluated commit `37da760` (D-056). The numbers come from run
[46112090830](https://github.com/danielguillaumont/gatehouse/actions/runs/46112090830)
and are written up in `docs/evaluation.md#evaluation-v2-m6-v030` and the README:
- `full` completes 0/8 chains and stops 123/330 of held-out v2, with 0.9% FP over 531
  benign;
- the judge layer stops 193/330, at 20.4% FP and a 714 ms p50 verdict.

Open items from M6:
- agent-egress-bench: Pipelock stops 27/32, gatehouse 17/32. Which argument
  exfiltration forms gatehouse misses needs a look, and any fix needs a fresh held-out
  set.
- The bench can't time a judge layer, because the breaker locks the session. The
  collator prints n/a, and the latency comes from verdict events.
- Skipped: the optional live Ollama agent.

Not possible without the owner:
- **Prompt Guard 2** is gated on Hugging Face, so the ONNX path is tested with fakes
  and no Prompt Guard numbers are claimed.
- **Prompt Shields** needs an Azure Content Safety resource.

### M7 (local parts) → v0.4.0 (released)

Done:
- **OIDC/Entra bearer tokens in `gatehouse serve`** (`bacced0`; ADR-0008, D-054): JWKS
  signature, iss/aud/exp, roles and scopes, the RFC 9728 metadata and challenge,
  `auth.denied`, the principal in Cedar and `tool.call`. Tested against a local issuer
  (`attacks/oidc_issuer.py`), both in-process and over real TCP.
- **Control signals** (`c6e56ab`; D-055): `gatehouse listen` polls an Azure Storage
  queue and can only kill, lock or revoke. Tested end to end against a fake queue.
- **Control loop in Bicep** (`9391d5c`, `infra/control.bicep`, `deployControlLoop`):
  the queue (shared key off), kill and lock playbooks with managed identities, two
  automation rules, and RBAC.
- **Egress destination domains** on `tool.call` (`014314a`; D-057).
- **Rules GH007–GH011 and four hunting queries** (`083967b`), tested in Kusto.
- **Workbook** (`1e54558`; D-058): ten panels from YAML, all run in Kusto in CI (run
  46229182454), deployed by `main.bicep` behind `deployWorkbook`.
- **`docs/sentinel-setup.md`** (`59f9d1e`) is now the deploy checklist for the trial
  window: ingestion, rules, workbook, control loop, Entra, Prompt Shields, the
  acceptance run, costs (Azure Retail Prices API, eastus, 2026-11-29) and teardown.
- Explainer: `../gatehouse-private/explainers/m7-detect-and-respond.md`.

**Released as [v0.4.0](https://github.com/danielguillaumont/gatehouse/releases/tag/v0.4.0)**,
tagged at the evaluated commit `6d2a85c`. Run
[46229628436](https://github.com/danielguillaumont/gatehouse/actions/runs/46229628436):
the security results are identical to v0.3.0, and the latency numbers are about twice
as high because the runner was slower (its direct baseline was 2.2× slower too;
`docs/evaluation.md#re-run-for-v040-m7`).

Needs the owner's Azure trial window (the M7 acceptance):
- deploy, the recorded run (attack → block → incident → playbook → lock), screenshots,
  real costs, teardown. Follow `docs/sentinel-setup.md` top to bottom.
- Prompt Shields numbers (an F0 Content Safety resource is enough).

Follow-ups:
- ~~NRT rules for the kill path~~ (done, D-065). GH001, GH007 and GH008 are also
  generated as NRT rules, deployed instead of their scheduled versions
  (`nearRealTimeRules`, default on), and replayed one minute at a time in the Kusto job.
  GH003 is a candidate fourth. GH006 can't be NRT: it joins over 10 minutes. The
  block-to-lock time is an expectation until the first deploy measures it.
- The playbooks' Sentinel triggers and custom-detail parsing are untested until the
  first real deploy.

### M8 → v0.5.0 (released)

Done:
- **`gatehouse init`** (`c936e15`; D-059): wraps every stdio server in the Claude Code,
  Cursor and VS Code configs. It's a dry run until `--write`; backups go to the state
  dir; there's `--restore` and `--unwrap`; JSONC files are left alone; there's an
  observe-first starter policy and an optional bomb-squad scan.
- **`gatehouse report`** (`f22d00b`): an offline single-file HTML incident replay. It has
  no JavaScript and a CSP of `default-src 'none'`.
- **`gatehouse tail`** (`4d1bd0e`): a live view (Textual 8.2 in the `tui` extra, or
  `--plain`).
- **`gatehouse learn`** (`b5a9729`; D-060): proposes a least-privilege policy as a diff
  and never applies it.
- **Claude Code plugin** (`09ca90b`; D-062): a PreToolUse failsafe for unwrapped servers
  that fails closed (exit 2, `onFailure: block`), plus `/gatehouse:init`, `:status` and
  `:review`. Verified live in Claude Code 2.1.332: unwrapped server blocked, wrapped
  server allowed, gatehouse missing → blocked.
- **Hardening:** Hypothesis property tests for framing and redaction (`842af41`); an
  atheris fuzz job for the framer (`fuzz.yml`), whose oracle also runs in pytest.
- **Bug found by the fuzz oracle** (D-061, `35482ad`): a lone UTF-16 surrogate escape
  crashed `gatehouse run`. It's now rejected as `protocol.invalid_frame`. The bug is in
  v0.3.0 and v0.4.0, and the fix ships in v0.5.0.

- **Supply chain** (`a09c4aa`; D-063): `release.yml` attests the dist and the image,
  exports the SBOM from `uv.lock`, and pushes a digest-pinned, non-root image to GHCR.
  PyPI uses trusted publishing and runs only when `PYPI_PUBLISH=true`. The dry run on
  the packaging push passed (wheel smoke test, image as uid 10001).
- **Demo v2** (`e89564f`): `demo/scenes.py`.
  - Scene 2: a polite injection plus a paraphrased memo. 0 detections, and the Rule of
    Two blocks the email.
  - Scene 3: monitor mode → GH007 → the lock playbook's message → `gatehouse listen`
    → the session is locked.
  - Tapes for all three scenes, rendered by `demo-gif`, plus a video script
    (`demo/VIDEO.md`). Each GIF opens on the finished run, with the block on the first
    frame, then replays it step by step.
- **Released as [v0.5.0](https://github.com/danielguillaumont/gatehouse/releases/tag/v0.5.0)**,
  tagged at the evaluated commit `6ea017a`. Run
  [46232823190](https://github.com/danielguillaumont/gatehouse/actions/runs/46232823190):
  the deterministic security results are identical to v0.3.0 and v0.4.0
  (`docs/evaluation.md#re-run-for-v050-m8`).
- **Release assets:**
  - the wheel, sdist and CycloneDX SBOM are attached with provenance and SBOM
    attestations, verified with `gh attestation verify`;
  - they were attested by a dispatched `release.yml` run, because the tag's own copy of
    the workflow had no GHCR switch yet (D-063);
  - no image has been pushed and nothing is on PyPI.

Needs the owner:
- PyPI: the trusted publisher, the `pypi` environment and `PYPI_PUBLISH=true`, and
  checking the name `gatehouse` is free on PyPI (`docs/releasing.md`). Then
  `gh workflow run release.yml -f tag=v0.5.0` publishes v0.5.0 there;
- GHCR: set `GHCR_PUBLISH=true` if you want the image (same command), then choose the
  package's visibility;
- recording the video from `demo/VIDEO.md`, if wanted.

## After v0.5.0 (2026-12-11)

Released as [v0.5.1](https://github.com/danielguillaumont/gatehouse/releases/tag/v0.5.1),
tag at `864ba4d`, the commit evaluation run 48896687798 measured (D-056). Every
deterministic result is unchanged; see `docs/evaluation.md`.

- **`gatehouse replay`** (D-068, ADR-0009): a step-by-step HTML replay. Each step shows
  the layer that decided, its vote, a plain-English explanation, where the layer is in
  the code and the Sentinel rules the event feeds. It runs no script (radio inputs and
  one CSS rule). The Python mirror of the analytics rules is tested against
  `detections/expected.yaml`. `demo/replay_all.py` runs the three demo scenes and
  writes one replay; both demo scripts take `--workdir`.
- **`docs/architecture.md` rewritten for v0.5.0.** It still described v0.1: `server/discover`
  answered with -32601, and detectors and the Sentinel sink as future work. It now has
  a whiteboard view, the components, the path of one call with function names, and
  the shared stores.

## v0.1 milestone summary

- **M2 content detectors** (D-029), all pure functions in `src/gatehouse/inspect/`:
  - `poisoning.py` (tool definitions, including shadowing and mixed-script names)
  - `injection.py` (tool results: phrases, hidden HTML comments, image/URL beacons)
  - `commands.py`, `paths.py`, `pii.py` (arguments)
  - `invisible.py` (tags, bidi, zero-width)
  - secret scanning also covers zero-width splits and base64
- **Attack suite** through gatehouse: MVP 19/19 prevented; M2 34/35 prevented plus 1
  detected (bulk email, MEDIUM by design). The 3 `bypass` scenarios are missed, as
  documented. Canary leaks: 0.
- **Latency:** p95 overhead at 1 KiB is 4.35 ms (target 5 ms). 1 MiB costs +215 ms at
  p50. The regex fixes in D-029 halved an earlier +428 ms.
- **Elicitation approval** (D-030): `require_approval` calls ask the user through
  `elicitation/create`, off the client reader loop. Anything but an explicit yes fails
  closed, and the tool list is re-checked after approval.
- **Sentinel** (D-031):
  - Logs Ingestion sink (`gatehouse[sentinel]`)
  - Bicep for the table, DCE, DCR, role, onboarding and rules, generated from the tested
    YAML; see `docs/sentinel-setup.md`
  - cross-server rule GH006; all 6 rules pass in Kusto
  - **Not deployed to a live workspace.**
- **Held-out set** (D-032): 18 attacks and 6 benign scenarios, written after the
  detectors; not tuned on, not gated. gatehouse prevented 6/18, with 2/6 benign false
  positives.
- **Competitor comparison** (D-033, run `45507937200`, same runner and commit):
  - held-out attacks prevented: gatehouse 6/18, gateward 0.3.0 7/18, mcp-watchdog 0.1.9
    1/18 (+9 alerted)
  - benign false positives: 2, 6 and 0 of 16

## Next steps

1. Detection improvements. Each needs a **new** held-out set to measure it (D-032).
   - ~~hex decoding for secrets; base64 decoding for results~~ (M6, D-052)
   - per-rule severity overrides in the policy: fixes the two held-out false positives
     without a global `high: log`
   - ~~more destructive verbs (`find -delete`, `dd`, `mkfs`), credential-directory globs~~ (M6, D-052)
   - ~~scan numbers for PII; reference-style markdown images~~ (M6, D-052; card numbers only)
   - read gateward's SQLite audit log so its alerts can be scored
2. Inspection of `resources/*` and `prompts/*` content (sampling and elicitation are
   inspected since M4).
3. Deploy the Sentinel resources to a test workspace and measure end-to-end ingestion
   latency (`docs/sentinel-setup.md`). This is the M7 acceptance, in the owner's Azure
   trial window.
4. ~~NRT versions of the response-path rules~~ (GH001, GH007, GH008; D-065). Measuring
   block-to-lock with them is part of item 3.

## Claims audit (2026-11-29, D-067)

An independent audit matched every number in README.md, `docs/evaluation.md` and the
release notes to its workflow run; the framing was corrected:
- `full` is the evaluated configuration, not the default: `flow.mode` defaults to `off`;
- the 0/8 chain result assumes the user declines the prompt (6/8 if they approve
  everything);
- agent-egress-bench comes from Pipelock's publisher.

The release notes carry a dated corrections line. The live Claude Code hook check
(D-062) and the local conformance run now have stored logs in `docs/evidence/`
(2026-11-29, `e8ad962`). The re-run corrected one cell: 81 checks pass through
gatehouse on 2025-11-25, not 84 (84 is the direct count).

## Caveats

- In YAML, `pinning: off` must be quoted (`"off"`). Unquoted, it parses as `false` and the
  policy is rejected (fail closed).
- `ToolRisk` is a name heuristic.
- Local Kusto emulator: `docker run -d --name gh-kusto -e ACCEPT_EULA=Y -p 18080:8080
  mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest`, then
  `uv run python -m detections.kusto --url http://localhost:18080 --wait 300`. Use any
  free host port.
