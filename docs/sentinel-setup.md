# Deploying gatehouse to Microsoft Sentinel

gatehouse writes events to a local JSONL file by default. This page is the checklist for
sending them to Sentinel, deploying the analytics rules and workbook, closing the
detect → respond loop, and tearing it all down again. The repo builds and tests every
resource here but deploys nothing: the commands run in your own subscription.

Work top to bottom. Steps 1–3 are the ingestion path and are enough on their own. Steps
4–6 are optional layers on top. Step 7 is the M7 acceptance run, step 8 the costs and
step 9 the teardown.

What `infra/main.bicep` creates (resource-group scope):

| Resource | Switch | Purpose |
|---|---|---|
| Log Analytics workspace | `createWorkspace` | Where events land. `false` uses an existing one. |
| `GatehouseEvents_CL` table | always | Columns generated from `detections/schema/GatehouseEvents_CL.json`. |
| Data collection endpoint (`gatehouse-dce`) | always | The HTTPS endpoint gatehouse uploads to. |
| Data collection rule (`gatehouse-dcr`) | always | Stream `Custom-GatehouseEvents_CL` → the table, `transformKql: source`. |
| Role assignment | `publisherPrincipalId` | Monitoring Metrics Publisher on the DCR, for the identity gatehouse runs as. |
| Sentinel onboarding | `enableSentinel` | Enables Sentinel on the workspace. |
| Analytics rules GH001–GH011 | `deployAnalyticsRules` | Generated from `detections/rules/*.yaml`, the files tested in the Kusto emulator. |
| Near-real-time GH001, GH007, GH008 | `nearRealTimeRules` (default `true`) | The same three queries as NRT rules, deployed **instead of** their scheduled versions, so the kill and lock paths start within about a minute of ingestion (D-065). Uses the preview API `2025-10-01-preview`: no stable API version has NRT rules. |
| Workbook "gatehouse - MCP agent tool use" | `deployWorkbook` | Generated from `detections/workbook/workbook.yaml`; every panel is run in Kusto (D-058). |
| Control loop (`control.bicep`) | `deployControlLoop` | Storage queue, kill and lock Logic App playbooks, two automation rules, their RBAC (D-055). |

## 0. Before the trial window

- [ ] Azure CLI 2.60 or later, signed in: `az login`.
- [ ] Owner on the resource group (or Contributor plus User Access Administrator), so the
      role assignments can be created.
- [ ] A budget alert in Cost Management on the subscription, for example $10 a month
      with alerts at 50% and 100%. Section 8 explains why that is plenty.
- [ ] The Bicep compiles here: `az bicep build --file infra/main.bicep --stdout > /dev/null`
      (CI does the same in the `infra` job).
- [ ] `uv sync --extra sentinel --extra http` if you'll run the control loop or HTTP mode.
- [ ] Decide which identity gatehouse runs as. On a workstation, it's simplest to use
      yourself: `az ad signed-in-user show --query id -o tsv`.

## 1. Deploy the ingestion path, rules and workbook

```sh
az group create -n rg-gatehouse -l eastus
```

Edit `infra/main.bicepparam`:
- `workspaceName`;
- `publisherPrincipalId` (the object id from step 0);
- `publisherPrincipalType`: `User` for yourself, `ServicePrincipal` for an app or managed
  identity.

Then deploy and read the outputs:

```sh
az deployment group create -g rg-gatehouse -n main -f infra/main.bicep -p infra/main.bicepparam
az deployment group show -g rg-gatehouse -n main \
  --query "properties.outputs.{endpoint: ingestionEndpoint.value, dcr: dcrImmutableId.value}"
```

- [ ] Deployment succeeded.
- [ ] Sentinel → Analytics shows GH001–GH011, enabled. With `nearRealTimeRules`, GH001,
  GH007 and GH008 are listed as "(NRT)" with rule type NRT, and there is no scheduled
  copy of them.
- [ ] Sentinel → Workbooks → My workbooks shows "gatehouse - MCP agent tool use".

Notes:
- **Existing Sentinel workspace:** set `createWorkspace=false` and `enableSentinel=false`.
- **Ingestion only:** `deployAnalyticsRules=false` and `deployWorkbook=false`.
- **Role propagation** can take a few minutes. Uploads fail with 403 until it has.
- **Redeploying is safe.** Rule names are the GUIDs in the YAML and the workbook name is
  derived from the workspace id, so both are updated in place, not duplicated.

## 2. Run gatehouse with the Sentinel sink

Either pass flags:

```sh
gatehouse run --name github --policy policy.yaml \
  --sentinel-endpoint https://gatehouse-dce-xxxx.eastus-1.ingest.monitor.azure.com \
  --sentinel-dcr-id dcr-0123456789abcdef0123456789abcdef \
  -- npx -y @modelcontextprotocol/server-github
```

or set `GATEHOUSE_SENTINEL_ENDPOINT` and `GATEHOUSE_SENTINEL_DCR_ID` in the MCP client's
`env` block, which is easier when one config file wraps several servers.
`GATEHOUSE_SENTINEL_STREAM` overrides the stream name (default
`Custom-GatehouseEvents_CL`). `gatehouse serve` takes the same flags.

**Authentication** is `DefaultAzureCredential`: managed identity on Azure hosts, your
`az login` session on a workstation, or `AZURE_CLIENT_ID` / `AZURE_TENANT_ID` /
`AZURE_CLIENT_SECRET` for a service principal. gatehouse never reads or stores a secret
for this itself.

**Behaviour:**

- Events are batched (up to 500, or every 5 seconds) and uploaded from a background
  thread. The proxy never waits on the network.
- The local JSONL log is still written. Keep it: it's the record of what happened if
  Sentinel ingestion fails.
- If uploads keep failing after retries, or the queue fills up, gatehouse emits
  `gatehouse.fail_open` to the local log and stderr, and traffic continues (ADR-0001).
- A half configuration (endpoint without a DCR id, or the other way round) refuses to
  start, rather than running without the feed you asked for.
- If the `sentinel` extra is missing, gatehouse starts and reports `gatehouse.fail_open`
  ("install gatehouse[sentinel]").

## 3. Check that events arrive

Ingestion latency is usually a few minutes. In the workspace:

```kql
GatehouseEvents_CL
| where TimeGenerated > ago(1h)
| summarize Events = count() by ServerName, EventType
```

- [ ] Rows arrive, with the `Host` and `ServerName` you expect.
- [ ] The workbook's Overview tiles are non-zero for the last hour.
- [ ] Record the ingestion latency: `TimeGenerated` vs `ingestion_time()` for a few rows
      (`| extend Lag = ingestion_time() - TimeGenerated | summarize percentiles(Lag, 50, 95)`).

To see the analytics rules fire without a live attack, replay the sample data:

```sh
uv run python - <<'PY'
import json, pathlib
from datetime import UTC, datetime
from gatehouse.events.sentinel import SentinelConfig, azure_uploader
cfg = SentinelConfig.from_env()   # GATEHOUSE_SENTINEL_ENDPOINT / _DCR_ID must be set
assert cfg is not None
rows = [json.loads(l) for l in pathlib.Path("detections/sample_data/events.jsonl").read_text().splitlines()]
now = datetime.now(UTC).isoformat()
for r in rows:  # make them recent so the rules' lookback windows include them
    r["TimeGenerated"] = now
azure_uploader(cfg)(rows)
PY
```

Rewriting every timestamp to "now" collapses the per-story spacing. That's fine for most
rules. GH006 needs its injection before its egress, so expect it to fire only from real
sessions, or after a replay that keeps the offsets.

**Don't replay the sample data with the control loop deployed** (step 4) unless you want
the playbooks to run: it contains High-severity stories, and the kill playbook will
engage the kill switch on every listening machine.

## 4. The control loop (optional)

Sentinel incidents and alerts from the gatehouse rules put control signals on a Storage
queue, and `gatehouse listen` on each machine applies them (D-055):

- a **High** incident from a gatehouse rule runs the `kill` playbook → the kill switch;
- any alert from a gatehouse rule runs the `lock` playbook → the session named in the
  alert's `AgentSessionId` custom detail is locked. GH002–GH010 carry it. GH001 (rug
  pull) is about a server's tool, not a session, and GH011 is about tokens, so their
  lock signals name no session and `gatehouse listen` rejects them as invalid. GH001 is
  High, so it takes the kill path instead.

Signals can only tighten controls. Releasing, unlocking and granting stay local human
actions (`gatehouse unlock`, `gatehouse review`, `gatehouse grant`).

1. Find the object id of the "Azure Security Insights" service principal, which runs
   playbooks for Sentinel:
   `az ad sp show --id 98785600-1bb7-4fb9-b9fa-19afe2c8a360 --query id -o tsv`.
2. In `main.bicepparam` set `deployControlLoop = true`,
   `securityInsightsPrincipalId` to that id, and `listenerPrincipalId` /
   `listenerPrincipalType` to the identity `gatehouse listen` runs as (often yourself).
   Redeploy as in step 1.
3. Read the queue URL: `az deployment group show -g rg-gatehouse -n main --query
   properties.outputs.controlQueueUrl.value -o tsv`.
4. On each machine:

   ```sh
   export GATEHOUSE_CONTROL_QUEUE_URL=https://<account>.queue.core.windows.net/gatehouse-control
   gatehouse listen            # polls every 10 s; --once for a scheduler
   ```

   Without `sig=` in the URL, `listen` authenticates with Microsoft Entra
   (`DefaultAzureCredential`). With a user delegation SAS appended, it uses the SAS.
   Shared-key access is off on the account, so there is no account key to leak.

Checklist:
- [ ] The two playbooks (`gatehouse-kill`, `gatehouse-lock`) are enabled and their
      Sentinel connection shows as connected (Logic App → API connections).
- [ ] Sentinel → Automation shows "gatehouse: kill switch on High incidents" and
      "gatehouse: lock the agent session on gatehouse alerts".
- [ ] `gatehouse listen --once` runs without a `gatehouse.internal_error` (a 403 here
      means the Message Processor role hasn't propagated yet).
- [ ] After the first lock run, open its run history and check that the composed
      message's `session` is not empty. If it is, the alert's custom details didn't
      parse, and `listen` will reject the signal with a `control.signal` event.

## 5. Entra ID tokens for `gatehouse serve` (optional)

HTTP mode can require an Entra access token from every client (ADR-0008).

1. Register an app for the gatehouse endpoint and make it issue v2.0 tokens. Otherwise
   the issuer is `https://sts.windows.net/<tid>/` and validation fails:

   ```sh
   APP=$(az ad app create --display-name gatehouse-mcp --query appId -o tsv)
   az ad app update --id $APP --identifier-uris api://$APP --set api.requestedAccessTokenVersion=2
   ```

2. Expose a scope (for example `mcp.call`) under "Expose an API", or define an app role
   and assign it. For a quick test with the Azure CLI as the client, pre-authorize the
   Azure CLI's client id `04b07795-8ddb-461a-bbee-02f9e1bf7b46` on that scope.
3. Start gatehouse. With v2.0 tokens the audience is the app's client id:

   ```sh
   gatehouse serve --name tickets --policy policy.yaml --upstream https://mcp.example/mcp \
     --oidc-issuer https://login.microsoftonline.com/<tenant-id>/v2.0 \
     --oidc-audience $APP --oidc-require-scope mcp.call \
     --resource-url http://127.0.0.1:8765/mcp
   ```

4. Get a token and call it: `az account get-access-token --scope api://$APP/mcp.call
   --query accessToken -o tsv`.

- [ ] A call without a token gets 401 with a `WWW-Authenticate` challenge pointing at the
      protected resource metadata.
- [ ] A call with the token succeeds, and `tool.call` events carry
      `Details.Principal = <tid>/<oid>`.
- [ ] A burst of bad tokens raises GH011 (10 or more failures from one address).

Single-tenant issuers only; `common` isn't supported.

## 6. Prompt Shields (optional)

1. Create a Content Safety resource on the free tier:

   ```sh
   az cognitiveservices account create -n gatehouse-cs -g rg-gatehouse -l eastus \
     --kind ContentSafety --sku F0 --yes
   az cognitiveservices account keys list -n gatehouse-cs -g rg-gatehouse --query key1 -o tsv
   ```

2. Put the key in `GATEHOUSE_CONTENT_SAFETY_KEY` in the environment gatehouse runs in, and
   add the classifier to the policy (`docs/policy.md#classifiers`):

   ```yaml
   classifiers:
     - id: shields
       kind: prompt_shields
       endpoint: https://gatehouse-cs.cognitiveservices.azure.com
       key_env: GATEHOUSE_CONTENT_SAFETY_KEY
       mode: shadow          # measure on your own traffic first
   ```

- [ ] `classifier.verdict` events with `DetectorId = classifier.shields` appear (the
      workbook's classifier panel).
- [ ] No `classifier-unavailable` verdicts. If there are, check the key, the endpoint
      and the rate limit (F0: 5 requests per second).

Tool results leave the machine with this backend. Only enable it where that's allowed.

## 7. Acceptance run (M7)

The roadmap's acceptance is one recording: attack → block → Sentinel incident → playbook
→ gatehouse locks the session, with the time it took. With the control loop deployed
and `gatehouse listen` running:

1. Start a screen recording and note the wall-clock time.
2. Run the rug-pull demo through Claude Code (`demo/README.md`, section 2) with
   `GATEHOUSE_SENTINEL_ENDPOINT` and `GATEHOUSE_SENTINEL_DCR_ID` added to the `env`
   block of the MCP config. The pin mismatch blocks the tool and raises GH001, which is
   High, so the kill playbook runs. Use this rather than `python -m attacks`: the attack
   harness gives every scenario a throwaway state directory, which `gatehouse listen`
   never sees.
3. Wait for the incident, open it, then open the `gatehouse-kill` run.
4. Ask Claude Code for the weather again. The call is blocked by the kill switch, with
   the incident id in the reason, and `control.signal` and `control.kill_switch`
   events appear.
5. Remove the kill switch (`gatehouse kill --off`, or delete `<state dir>/KILL`) to
   restore service.

Record, from the events, each timestamp: attack call, `TimeGenerated` in Sentinel,
incident created, playbook run, `control.signal` applied.

**Timing.** With `nearRealTimeRules = true` (the default), GH001, GH007 and GH008 are
NRT rules (D-065). Microsoft documents that NRT rules run once a minute over the events
ingested in the previous minute, with a built-in two-minute delay. The expected path is:

| Step | Bound | Source |
|---|---|---|
| gatehouse sends the batch | ≤ 5 s | `FLUSH_INTERVAL_S` in `src/gatehouse/events/sentinel.py` |
| Logs Ingestion → queryable | variable, usually minutes | Azure Monitor; measure it in step 4 of section 3 |
| NRT rule fires | about 1–3 min after ingestion | NRT docs: one-minute runs, two-minute delay |
| Automation rule → playbook → queue | seconds (expected) | untested until deployed |
| `gatehouse listen` applies it | ≤ 10 s | `--interval` default |

So block to lock should come in under 5 minutes when ingestion takes a minute or two,
but that's an expectation, not a measurement. Record each timestamp and report the
measured time as it is. With `nearRealTimeRules = false`, the scheduled versions run
every 15 minutes, so the worst case is about 15 minutes plus ingestion.

Switching `nearRealTimeRules` on an existing deployment adds the new rules but doesn't
delete the old ones (incremental deployment). Delete the duplicates in Sentinel →
Analytics, or each event raises two alerts and runs the playbooks twice.

Screenshots to keep (redact the tenant and subscription ids): the incident with its
entities and custom details, the playbook run history, the workbook, and the
`control.signal` event in the local log.

## 8. Costs

Retail list prices from the public Azure Retail Prices API
(`https://prices.azure.com/api/retail/prices`), region `eastus`, USD, retrieved
2026-11-29. Your agreement, region or currency may differ. The free Sentinel trial
(the "Free Trial Analysis" meter) covers analysis charges on a new workspace for the
trial period.

| Meter | List price | gatehouse use |
|---|---|---|
| Log Analytics, Analytics Logs ingestion | $2.30 / GB after the first 5 GB a month | Events average about 1 KB (the sample data: 1,023 bytes). 10,000 events ≈ 10 MB ≈ $0.02. |
| Sentinel, pay-as-you-go analysis | $4.30 / GB | The same volume again, $0.04 per 10,000 events, unless the trial applies. |
| Log Analytics retention | $0.10 / GB / month beyond the included period | At about 1 KB per event, negligible at this volume either way. |
| Logic Apps (Consumption) connector actions | $0.000125 standard, $0.001 enterprise | One Sentinel trigger per playbook run. Compose and HTTP are built-in actions, with the first 4,000 at $0 and then $0.000025 each. At most about $0.001 per run. |
| Storage queue operations (Standard LRS) | $0.004 / 10,000 | `gatehouse listen` polls every 10 s: about 260,000 reads a month per machine, about $0.10. |
| Content Safety, Standard text records | $0.375 / 1,000 records | A record is up to 1,000 characters. gatehouse sends at most 5 chunks of 2,000 characters per item, so at most 10 records ($0.00375) per result. |
| Content Safety, Free (F0) | $0 for 5,000 text records a month | Includes Prompt Shields. About 2,500–5,000 short results a month. |

For the M7 acceptance run (a few thousand events, a handful of playbook runs, a day of
polling, the F0 Content Safety tier), the total is well under $1. The budget alert in
step 0 catches anything left running.

Sources for the Content Safety terms: the pricing page
(`https://azure.microsoft.com/pricing/details/content-safety/`) for the text-record
definition and the F0 allowance, and the Content Safety overview's query-rate table
for the F0 limit of 5 requests per second (both read 2026-11-29).

## 9. Teardown

```sh
az group delete -n rg-gatehouse --yes
# Content Safety accounts are soft-deleted; purge to release the name and stop billing for good
az cognitiveservices account purge -l eastus -g rg-gatehouse -n gatehouse-cs
az ad app delete --id $APP          # if you made one in step 5
```

- [ ] The resource group is gone: `az group exists -n rg-gatehouse` prints `false`.
- [ ] Unset `GATEHOUSE_SENTINEL_*` and `GATEHOUSE_CONTROL_QUEUE_URL` in the MCP client
      configs, or gatehouse will report `gatehouse.fail_open` for every failed upload.
- [ ] Stop `gatehouse listen`.
- [ ] Record the actual cost from Cost Management a day later (charges lag) in
      `docs/evaluation.md`.

## What's tested here and what isn't

| Tested in this repo | How |
|---|---|
| Rule KQL runs and returns the expected rows | Kusto emulator in CI (`detections` job, D-027) |
| Workbook panels run and return rows | Same job, `workbook/*` entries in `detections/expected.yaml` (D-058) |
| Table schema matches the event model | `gatehouse table-schema` generates the schema; tests compare |
| Bicep inputs match the rules, schema and workbook | `tests/detections/test_infra.py` |
| Bicep compiles, with known resource types and API versions | `infra` CI job (`az bicep build`) |
| Sink batching, retries, fail-open reporting | `tests/events/test_sentinel.py` (fake uploader) |
| Playbook messages applied by `gatehouse listen` | `attacks/fake_queue.py` and the listener tests (D-055) |
| Entra-style token validation | `attacks/oidc_issuer.py`, in-process and over TCP (ADR-0008) |

Not tested here, because it needs a subscription: the deployment itself, role
propagation, a real upload, the playbooks' Sentinel triggers and custom-detail parsing,
real Entra tokens, the Prompt Shields endpoint, and Sentinel-only KQL behaviour the
emulator can't run. The rules and panels avoid Sentinel-only operators for that reason.
