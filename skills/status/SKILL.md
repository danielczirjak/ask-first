---
name: status
description: Shows what Ask First is waiting on (actions that need the owner's yes, with their codes and expiry) and the last ledger lines. Use when the owner asks what is waiting for a yes, what Ask First blocked, or what was approved and used.
---

# Ask First status

Run exactly this command, with nothing added before or after it:

```
python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/gate.py" status
```

Show the owner the output as it is. For each waiting action, give the code and the exact reply that approves it: a message that is only `yes, code ABCDEF`, with nothing else in it. A question, a second sentence or a no in the same message approves nothing. Do not approve anything yourself, and do not put a code into any tool call, scheduled prompt or message to another session: only the owner's own typed message can approve.
