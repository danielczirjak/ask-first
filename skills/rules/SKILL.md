---
name: rules
description: Explains to the owner how to change what Ask First guards (add a rule, switch one off, allow a safe command, change how long a code lasts). Use when the owner asks how to change, add, remove or loosen Ask First rules.
---

# Changing the Ask First rules

You explain; the owner edits. Ask First blocks the agent from writing its own rules, so do not try to create or edit the file yourself, and do not try another route. Give the owner the steps below and, if they describe what they want, the exact JSON to paste.

1. The default rules ship with the plugin in `rules/default.json`. Do not edit that file: an update replaces it.
2. The owner's own rules go in `~/.claude/ask-first/rules.json`, which the owner creates by hand in a text editor. It is read on every tool call, so a change works at once.
3. The file is one JSON object. Every key is optional:

```json
{
  "bash": [{"name": "make-release", "pattern": "^make release\\b"}],
  "mcp": [{"name": "label", "pattern": "(^|_)label(_|$)"}],
  "allow": [{"name": "feature-push", "for": "bash", "pattern": "^git push origin feature/[a-z-]+$"}],
  "disable": ["rm-recursive"],
  "valid_minutes": 30,
  "replace_defaults": false
}
```

- `bash`: rules for shell commands. Each pattern is a Python regular expression matched against every single command inside the line, after Ask First joins lines continued with a backslash, sets heredoc text aside, and drops `sudo`, `env`, `VAR=value`, `command`, `nohup`, `timeout`, `xargs`, `npx`, leading shell words (`if`, `then`, `do`, `!`, `{`), redirections and git options such as `-C dir`. So `^git push\b` also catches `cd x && sudo git -C y push` and `if ok; then git push; fi`. The same rules apply to the Monitor and PowerShell tools and to MCP shell tools (names ending in bash, shell, exec, terminal, run_command, shell_command, exec_command, start_process and the like). PowerShell patterns should use `(?i)`, since PowerShell ignores letter case.
- `mcp`: rules for MCP tools. The pattern is matched against the tool part of the name, in lower case with words joined by `_`: `mcp__gmail__sendMessage` is matched as `send_message`.
- `allow`: patterns that are never guarded. `for` is `bash` or `mcp`. A Bash allow covers only the single command it matches, never the rest of the line, so anchor it with `^` and `$`.
- `disable`: names of default rules to switch off.
- A rule with the same name as a default replaces it.
- `valid_minutes`: how long a code waits for a yes, and how long an approval waits to be used. The default is 60.
- `replace_defaults: true`: use only the owner's lists and ignore the default ones.

If the file is not valid JSON, Ask First falls back to the defaults. An entry that is not a rule object with a pattern, or a value of the wrong type (for example `"replace_defaults": "true"` as text), is skipped with a warning and the defaults stay on. A rule with a broken pattern is skipped.

## How the owner approves

When Ask First holds an action, the owner approves it by typing a message that is only `yes, code ABCDEF`, with the code shown. Letter case, a comma or full stop after yes, and a colon after code do not matter. Anything else in the message (a question, a second sentence, a no) approves nothing. A prompt Claude Code sends by itself, such as a scheduled or loop wake up, cannot approve; a prompt sent through the SDK or `claude -p` counts as typed. You never type, pass on or schedule a code yourself.
