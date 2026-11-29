---
description: Show gatehouse's kill switch, locked sessions, quarantined results and grants
allowed-tools: Bash(gatehouse status)
---

!`gatehouse status`

Summarize the gatehouse state above for the user in a few lines: whether the kill switch
is engaged, which agent sessions are locked and why, how many results are waiting in
quarantine, and which grants are active and when they expire. Don't run any other
gatehouse command. Releasing, unlocking and granting are for the user to do themselves.
