# ADR-0009: The step-by-step replay runs no script

- Status: accepted (2026-12-11)
- Decision log: D-068.

## Context

`gatehouse report` (M8) is a table per session: good for an analyst scanning for what
went wrong, poor at showing *how* gatehouse reached a decision. The layers (framing,
response controls, pinning, policy, detectors, the Rule of Two, approval) are the
architecture, and nothing showed them working on real events. A step-by-step view
answers "what happened, in order, and which layer decided?" for an incident review, a
demo, or someone learning the codebase.

Stepping through events is the kind of thing a page would normally do in JavaScript.
But the report's guarantee is that the file loads nothing and runs no script
(`default-src 'none'`). Event fields carry attacker-chosen text (tool names,
server-reported names, reasons that quote a server), so the guarantee is what makes an
escaping mistake harmless instead of an XSS in an analyst's browser.

## Decision

- **A separate command and file**, `gatehouse replay`, next to `gatehouse report`. The
  report stays as it is.
- **No script.** Each session is a group of radio inputs, one per step, each followed by
  its panel. One generic rule, `.deck > input:checked + .panel {display: block}`, shows
  the selected step. Step links and Previous/Next are `<label for=…>`, and the arrow
  keys move between radios natively. There is no per-step CSS, so the stylesheet
  doesn't grow with the log and holds no event data.
- **Same Content-Security-Policy as the report:** `default-src 'none'; style-src
  'unsafe-inline'`, no `script-src` at all.
- **Ids come from counters** (`s3-17`), never from session ids or other event data.
  Every value is HTML-escaped.
- **Layer attribution is derived, not logged.** `DecisionBasis`, `EventType`,
  `DetectorId` and `Action` already identify the deciding layer, so the event schema
  doesn't change.
- **The Sentinel mirror is tested against the KQL's expectations.** The replay shows
  which analytics rules each event feeds. That logic is a Python mirror of
  `detections/rules/`, and a test runs it over the sample data and checks it against
  `detections/expected.yaml`, the file the Kusto tests use. A new rule without a mirror
  fails `test_rule_titles_cover_exactly_the_shipped_rules`.

## Alternatives

- **Inline JavaScript with a hash-pinned `script-src`.** Allows autoplay, a highlighted
  current step in the list and keyboard shortcuts. Rejected: it gives up the "runs no
  script" property for convenience, and a page that shows attacker-chosen text is the
  last place to do that.
- **Add steps to `gatehouse report`.** Rejected: the report is for scanning many
  sessions, the replay for reading one. Mixing them makes both worse.
- **A live web console.** Rejected: gatehouse ships no web server for humans (the
  roadmap keeps dashboards out of scope; case-zero is the SOC UI). A static file works
  offline and can be attached to an incident ticket.

## Consequences

- No autoplay, and the step list doesn't highlight the current step (the panel says
  "Step n of N"). Both would need script or per-step CSS.
- Pages are bounded: at most 50 sessions and 2,000 steps, with a note pointing to
  `--session` and `--since` for the rest.
- The Sentinel column is per file: GH005, GH006 and GH011 are computed over the events
  given, so a replay of one session can miss a burst that spans others. The footer says
  the matches cover these events only.
