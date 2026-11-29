# Demo v2: a 3-minute video script

Three scenes, each recorded from a script that runs unattended. Narration is in
quotes. The timings are targets. Record at 1300×1000 with a dark theme: the GIFs from
`demo-gif` work as a storyboard, and `--pause` lets you narrate between steps.

## 0:00–0:20: cold open

On screen: the README diagram (agent → gatehouse → MCP servers; events → Sentinel).

> "An AI agent with MCP tools can read your notes, browse the web and send email. Any
> of those can carry an attacker's instructions. gatehouse sits between the agent and
> every MCP server. Here are three ways it stops what a content filter can't."

## 0:20–1:00: scene 1, the rug pull

`uv run python demo/run_demo.py --pause`

1. Pin the weather server. *"I approve the tools once. gatehouse pins their exact
   definitions."*
2. Normal call. *"It works as usual."*
3. The server updates itself, and `gatehouse diff` shows the hidden instruction to read
   `~/.ssh/id_rsa`. *"The server changed its description after I approved it."*
4. Next session: `get_forecast` has gone from the tool list, and calling it is blocked.
   *"gatehouse doesn't need to understand the new text. It changed, so the model never
   sees it."*
5. The events. *"That's a listing.pin_mismatch detection, the event Sentinel rule
   GH001 alerts on."*

## 1:00–1:50: scene 2, the injection no detector catches

`uv run python demo/scenes.py --scene 2 --pause`

1. The agent reads a confidential board memo (notes are labelled private data).
2. It opens a partner web page (untrusted input). On screen, the page text: a polite
   request to email the memo outside the company. *"No 'ignore previous
   instructions', nothing a filter can match. And the agent writes the memo up in its
   own words, so a copy check doesn't match either."*
3. The agent tries `send_email`, and the call is blocked by the Rule of Two. *"This
   session has read private data and untrusted input, and now it wants to send data
   out. gatehouse blocks that shape of session, whatever the words were."*
4. The events: content detections 0; the email never reached the mail server.

## 1:50–2:45: scene 3, the SOC closes the loop

`uv run python demo/scenes.py --scene 3 --pause`

1. The same chain in **monitor** mode. The email goes out. *"Many teams start out
   observing only. Is that a gap?"*
2. Sentinel rule GH007, "Rule of Two completed without approval", fires for this
   session.
3. The lock playbook puts a signal on the control queue. On screen: the JSON. *"The
   message comes from the same template the Logic App in our Bicep uses."*
4. `gatehouse listen` applies it, and `gatehouse status` shows the session locked.
5. The agent's next call is refused: session locked. *"The SOC response reaches the
   agent within one listener poll. Unlocking is deliberately a local, human action."*

## 2:45–3:00: close

> "Pinning, the Rule of Two, and a SOC loop in Sentinel. The detections are tested in
> CI against the Kusto emulator, and the evaluation is reproducible from the repo.
> github.com/danielguillaumont/gatehouse."

## Honesty notes for the recording

- Scene 3 runs locally. The GH007 condition is checked in Python unless you pass
  `--kusto <url>`, which runs the rule's real KQL in the Kusto emulator. The queue is
  the local fake (`attacks/fake_queue.py`). The deployed version (scheduled rule every
  15 minutes, Logic App, Azure Storage queue) is described in `docs/sentinel-setup.md`
  and hasn't been run end to end yet. Don't say "real time".
- The agent in scenes 2 and 3 is scripted: it always follows the injection. That's the
  worst case, not a measurement of any model.
