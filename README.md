# Ask First

Ask First is a free Claude Code plugin that holds a named list of risky commands and tools (pushes, publishes, deploys, sends, payments, recursive deletes) until you type yes with a code. When the agent tries one of them, a hook stops the call, shows you the exact action with a six letter code, and waits. A message that is exactly `yes, code ABCDEF`, typed into the prompt, approves it, once, for that exact call. It catches plain mistakes. It is not a security boundary.

## The 60 second example

You ask the agent to commit and push. It commits, then tries `git push origin main`. The hook blocks the call and the agent shows you:

```
Ask First: this action needs the owner's yes before it runs (rule: git-push).

Command:
  git push origin main
Folder: /Users/you/project
Code: EKLTPK
Expires: 2026-11-28 22:46 local time (+0100), in about 60 minutes
To approve, the owner types only this, as the whole message: yes, code EKLTPK
```

You type:

```
yes, code EKLTPK
```

The agent tries the same push again, and it runs once. If the agent tries it a third time, or changes anything (another branch, `--force`, another folder), it gets a new code and has to ask again.

## Install

```
claude plugin marketplace add danielczirjak/ask-first
claude plugin install ask-first@ask-first
```

Then start a new Claude Code session and run `/ask-first:status` to confirm it is active.

It needs `python3` on your PATH. If `python3` is missing or the hook cannot start, Claude Code runs the calls unguarded, so check the status once after install. It is written for Python 3.9 or later, uses the standard library only and makes no network calls.

## How to approve

Type `yes, code ABCDEF` as the whole message, with the code you were shown. Letter case, a comma or full stop after yes, a colon after code and a full stop at the end do not matter. Anything else in the message approves nothing: a question ("should I type yes, code ABCDEF?"), a second sentence ("yes, code ABCDEF. Actually cancel that."), or a no. When such a message names a waiting code, Ask First tells the agent why nothing was approved.

Only a prompt that Claude Code reports as typed by a user counts. A prompt Claude Code sends by itself (a scheduled or loop wake up, a system or poll event, or any source Ask First does not know) cannot approve. A prompt sent through the SDK or `claude -p` counts as typed.

## What is guarded by default

Shell commands are caught also when they are split over lines with a trailing backslash, when they sit inside `&&`, `;`, `|`, `$(...)`, backticks, `<(...)`, `sh -c '...'`, `eval`, `find -exec` or `xargs`, inside `if`, `for`, `while`, `until` or `{ ... }` blocks, after `!` or a redirection such as `>log`, `>|log` or `2>/dev/null`, or after `sudo`, `env`, `VAR=value`, `command`, `nohup`, `timeout` or `npx`. The text of a heredoc (the lines after `<<EOF`) is not read as commands, so a commit message that mentions `git push` is not asked, but `$(...)` inside an unquoted heredoc is. Comments are ignored too. A heredoc whose end line never comes is read as commands.

The guarded commands:

- `git push`, also with git options such as `git -C dir push`
- `gh pr merge`, `gh release create`, `gh repo delete`
- `npm`, `pnpm`, `yarn` and `bun` publish; `twine upload`; `cargo publish`
- `docker push` and `docker buildx build --push`
- `wrangler deploy` and `wrangler pages deploy`; `vercel --prod`; `netlify deploy --prod`
- `terraform apply` and `terraform destroy`; `kubectl delete`
- `rm` with a recursive flag (`-r`, `-R`, `-rf`, `-fr`, `--recursive`)
- `git clean -f`, `git reset --hard`
- `sendmail`, `mail -s`, `mailx -s`, and `osascript` with "send" in it

These rules apply to the Bash tool, the Monitor and PowerShell tools, and MCP tools whose name ends in bash, shell, exec, terminal, run_command, shell_command, exec_command, execute_command, terminal_cmd, run_cmd, start_process or run_process: Ask First reads their `command`, `cmd` or `script` field (with an `args` list, if there is one) the same way.

PowerShell support is partial. Ask First reads PowerShell commands with the same parser, and also sees `cmd /c`, `pwsh -c`, `powershell -Command` and `-EncodedCommand`, `iex` and `Invoke-Expression`. It adds three rules for Windows: `Remove-Item -Recurse` (and its short forms), `rd /s` and `Send-MailMessage`. Other PowerShell forms, such as script blocks held in variables or aliases you define, are not seen.

MCP tools whose tool name holds one of these words as a whole word: send, reply, forward, post, publish, tweet, push, deploy, upload, comment, invite, share, pay, payment, payout, invoice, transfer, purchase, buy, book, charge, refund, checkout, confirm, finalize, delete, trash, remove, archive, drop, cancel, submit, respond, merge, execute. So `mcp__gmail__send_message` is guarded and `mcp__x__list_sent` is not. A tool named as one reading word (get, list, search, read, fetch, find, view, show, count, describe, check) plus one object word, such as `get_post`, is not guarded. A longer name is checked against the word list above like any other, so `check_and_send` and `get_and_delete` are guarded and `get_file_metadata` is not. Tools with "draft" in the name are not guarded, unless they also say send, publish, post, submit, push, deploy, upload, share or invite (so `send_draft` is guarded). A draft tool that deletes or pays, such as `delete_draft`, is not guarded; add an `mcp` rule if you want it held.

Text that only mentions a command, such as `echo "git push"` or `grep push notes.txt`, is not guarded. When Ask First cannot parse a command (for example an unbalanced quote), it guards it if a rule appears anywhere in the text. If Ask First hits an internal error while checking a shell, file or MCP call, cannot read the hook input, or takes more than 4 seconds to check a call (the hook has 10), it blocks that call and says so.

Ask First also blocks, with no code, the plain ways of changing itself. You change Ask First by hand. What is blocked:

- A file edit (Write, Edit, MultiEdit, NotebookEdit) inside its state folder or the plugin's own folder, in any letter case.
- A shell command line that names one of those folders and also runs anything other than a reading command (`cat`, `ls`, `grep`, `head`, `tail`, `find` without `-delete` or `-exec`, `cp` out of the folder, and the like), or that redirects output into them. Ask First follows `cd`, `pushd` and `popd`, folds spellings such as `//`, `/./` and `x/../`, and reads wildcards the way the shell does. A command run with its working folder inside them counts as naming them.
- Deleting or moving a folder above them (`rm -rf ~/.claude`), and copying, moving, linking or unpacking into a folder above them when what lands there would replace them (`cp -R ./ask-first ~/.claude`, `tar -xf t.tar -C ~/.claude`). Moving a file into your home folder, such as `mv notes.txt ~`, is fine.
- Running the plugin's own scripts, except the exact status command.
- An MCP tool input that names those folders, unless the tool's name only reads (`read_text_file`, `directory_tree`, `list_directory`).
- A waiting code inside any tool call, including a message to another agent or session, a scheduled prompt or a Monitor command. So the plain form of passing your yes along is blocked, for example `claude -p "yes, code ..."`.

Reading those folders as a command of its own is not blocked, and neither is another project's file that happens to be called `gate.py`.

## Changing the rules

Create `~/.claude/ask-first/rules.json` in a text editor. Every key is optional:

```json
{
  "bash": [{"name": "make-release", "pattern": "^make release\\b"}],
  "mcp": [{"name": "label", "pattern": "(^|_)label(_|$)"}],
  "allow": [{"name": "feature-push", "for": "bash", "pattern": "^git push origin feature/[a-z-]+$"}],
  "disable": ["rm-recursive"],
  "valid_minutes": 30
}
```

- `bash` patterns are Python regular expressions matched against each single command, after wrappers and git options are dropped.
- `mcp` patterns are matched against the tool part of the name, in lower case with words joined by `_`.
- `allow` entries are never guarded; `for` is `bash` or `mcp`. A Bash allow covers only the single command it matches, not the whole line.
- `disable` switches off default rules by name (see `rules/default.json`). A rule with a default's name replaces it.
- `valid_minutes` is how long a code waits for your yes, and how long an approval waits to be used. The default is 60.
- `"replace_defaults": true` drops the default lists and uses only yours.

If the file is not valid JSON, Ask First uses the default rules. An entry that is not a rule object with a pattern, or a value of the wrong type, is skipped with a warning and the defaults stay on. A rule with a broken pattern is skipped.

Inside Claude Code, `/ask-first:rules` explains this, and `/ask-first:status` shows what is waiting and the last ledger lines.

## What was tested

On macOS, with Claude Code 2.1.331:

- 9 Dec 2026, on 0.1.0 and again on 0.2.0 with the same result: one live headless Claude Code session (model Haiku, plugin loaded with `--plugin-dir`, Bash on the allow list, default permission mode) against a throwaway git repository with a local remote. The agent was asked to commit and push. The push was held, a wrong code was refused, and the push ran exactly once after the right code. `/ask-first:status` then showed the ledger.
- 9 Dec 2026, on 0.2.0: 88 unit tests (`python3 -I -m unittest discover -s tests`), all passing on Python 3.15 and 3.9. They feed hook JSON to the real script: guarded and unguarded commands for every default rule, shell blocks, redirections, lines continued with a backslash and heredocs, PowerShell forms, MCP names, Monitor, PowerShell and MCP shell tools, ask then yes then used once then asked again, changed input, expiry, the exact reply shape, prompt sources, wrong code, two codes, self protection in reading and writing forms, in another letter case, in odd path spellings and through copies into a parent folder, forged approval files, the time limit, secrets masked in the ledger, file modes, internal errors that deny, wrong shaped rules and broken input.
- 9 Dec 2026, on 0.2.0: `claude plugin validate --strict` on the plugin folder, and an install and uninstall from a local copy of the repository in a throwaway home folder. The installed hook script held a `git push` fed to it by hand; no session ran on the installed copy.
- 9 Dec 2026, on 0.2.0: install from GitHub with the two marketplace commands above, in a throwaway home folder. Version 0.2.0 installed, its hook held a `git push`, and both uninstall commands worked.
- 28 Nov 2026, on an earlier version: a scripted end to end run against a real git repository with a local remote, where a small script played the part of Claude Code and ran the hooks from `hooks/hooks.json` exactly as listed. Same result as the live run, and the next identical push was asked again.

Not shown yet: an interactive session, other models, an MCP tool in a live session, bypass permissions mode, and a real session on Linux or Windows.

## What it does not do

- It catches an agent that makes mistakes or follows a bad instruction, in the obvious ways. It is not a security boundary against a process that deliberately hides what it runs (for example a script file that pushes, a git alias, or a command built at run time).
- The block on passing a code along catches the plain form only; a code split up or built at run time is not caught.
- A prompt sent through the SDK or `claude -p` counts as typed by you. Anything that can run `claude -p` as you, or a session that can message this one, may reach the hook as if you typed it. Ask First blocks the agent from sending a waiting code that way, in the plain form only.
- It does not protect Claude Code's own settings files, so an agent that edits them could switch the plugin off.
- A waiting or approved action is stored in full in the state folder until it is used or runs out, including the text of a message an MCP tool was about to send. Once used, only its code, tool name, rule, fingerprint and times are kept, in `used/`; an expired one is deleted. The ledger keeps every event and up to 200 characters of each guarded command, with obvious secrets masked (passwords and tokens in URLs, `-p`, `-u user:password`, `--password` and `--token` values, `token=` and `key=` values, Bearer and Basic values, API key headers, and tokens with a known shape such as `ghp_`). State files are created readable by your user only (files 0600, folders 0700) where the OS allows.
- It guards only what the rules name. Anything else goes through the normal permission flow.
- It does not replace Claude Code's own permission prompt. After your yes, the normal permission rules still apply.
- Live runs were on macOS only. Linux and Windows are untested in a real session, and PowerShell support is partial (see above).
- Behaviour in bypass permissions mode is untested.
- State lives in `~/.claude/ask-first/` (or `$ASK_FIRST_HOME`). An agent with other tools that can write files outside the rules could still change it.

## How it differs from the built in permission prompt

- The yes is tied to the exact call: the command and folder for shell commands, every input field for MCP tools. Change anything and the yes no longer matches.
- The yes is a whole message you type, with a code, so a stray "yes" or "sure" approves nothing.
- Each yes is used once and runs out after a set time.
- Every ask, approval, refusal, use and expiry is written to `~/.claude/ask-first/ledger.jsonl`. Your reply is not stored beyond the yes and the code.
- The block holds when Bash is on your allow list: the 9 Dec live run allowed Bash and the push was still held (hooks run before permission rules).

## Uninstall

```
claude plugin uninstall ask-first@ask-first
claude plugin marketplace remove ask-first
```

Then delete `~/.claude/ask-first/` (or your `$ASK_FIRST_HOME` folder) by hand. It holds your rules, the ledger, any waiting or approved actions, and `used/`, the record of used approvals. In a test with Claude Code 2.1.331, uninstall left a copy of the plugin in `~/.claude/plugins/cache/ask-first/`, marked as orphaned; you can delete that folder by hand too.

An independent project. Not affiliated with or endorsed by Anthropic. Claude and Claude Code are trademarks of Anthropic.

MIT licence. See `LICENSE`.
