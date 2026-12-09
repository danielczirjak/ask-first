#!/usr/bin/env python3
"""Ask First: one typed yes, with a code, for one exact tool call.

Claude Code runs this file as a hook. Standard library only, Python 3.9 or
later, no network. Run it with `python3 -I gate.py <command>`.

Commands
  pre     PreToolUse hook, run for every tool. Reads the hook JSON on stdin.
          If the call matches a rule, it either uses up an approval made for
          this exact call, or writes a pack with a code and denies the call so
          the agent asks. An internal error while checking a call denies it.
  prompt  UserPromptSubmit hook. Reads the owner's message on stdin. If the
          whole message is "yes, code ABCDEF" for a waiting pack, it came from
          the owner (source user or sdk, or no source given), and the checks
          pass, it records the approval. This is the only way to approve.
  status  Prints the waiting packs and the last ledger lines. Read only.

State lives in ~/.claude/ask-first/ (or $ASK_FIRST_HOME). Folders are made
0700 and files 0600 where the OS allows.
  pending/CODE.json   asked, waiting for the owner (holds the full input)
  approved/CODE.json  approved, not yet used (holds the full input)
  used/CODE.json      used once: code, tool, rule, fingerprint and times only
  ledger.jsonl        one JSON line per event, with obvious secrets masked
  rules.json          the owner's own rules (optional)
"""

import base64
import fnmatch
import hashlib
import json
import math
import os
import re
import secrets
import shlex
import stat
import sys
import time
from datetime import datetime, timedelta, timezone

# 24 letters: no I and no O, so a code cannot be misread as 1 or 0.
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ"
CODE_LENGTH = 6

# A code anywhere in a message (used to spot replies that are not a clean yes).
CODE_PATTERN = r"\bcode\s*:?\s*([A-Za-z]{%d})\b" % CODE_LENGTH
# The only reply that approves: the whole message is "yes, code ABCDEF".
APPROVAL_SHAPE = re.compile(r"\s*yes[,.!]?\s*code\s*:?\s*([A-Za-z]{%d})\s*[.!]?\s*" % CODE_LENGTH,
                            re.IGNORECASE)
# Words that turn a yes into a condition or a refusal (reported when a reply is refused).
HEDGES = r"\b(no|not|don't|dont|wait|hold|but|except|only|unless|maybe|later|change)\b"

# UserPromptSubmit "source" values that count as the owner typing. A missing
# source (older Claude Code) counts too. "sdk" is `claude -p` and the Agent SDK.
OWNER_SOURCES = ("user", "sdk")

FILE_TOOLS = ("Write", "Edit", "MultiEdit", "NotebookEdit")
# Built in tools that run a shell command from their "command" field.
SHELL_TOOLS = ("Bash", "PowerShell", "Monitor")
# MCP tools whose name ends like this run their "command" field as a shell command.
MCP_SHELL_SUFFIX = re.compile(r"(bash|shell|exec|terminal|run_command|shell_command|exec_command|"
                              r"execute_command|terminal_cmd|run_cmd|start_process|run_process)$")
# The input fields such a tool runs, in order.
MCP_SHELL_FIELDS = ("command", "cmd", "script")
# Tools that only read, or only talk to the owner: no check and no file access.
READ_TOOLS = frozenset((
    "Read", "Grep", "Glob", "LS", "NotebookRead", "WebSearch", "WebFetch", "TodoWrite", "TodoRead",
    "BashOutput", "TaskOutput", "KillShell", "KillBash", "TaskStop", "ToolSearch",
    "ListMcpResourcesTool", "ReadMcpResourceTool", "AskUserQuestion", "EnterPlanMode", "ExitPlanMode",
))
# An MCP tool named as one reading word plus one object word, such as get_post.
READING_MCP = re.compile(r"^(get|list|search|read|fetch|find|view|show|count|describe|check)_[a-z0-9]+$")

RENDER_LIMIT = 600
ACTION_LIMIT = 200

PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(os.path.abspath(__file__))))
# macOS and Windows file systems usually ignore letter case.
CASE_BLIND = sys.platform in ("darwin", "win32")


# ---------------------------------------------------------------- paths

def state_dir():
    home = os.environ.get("ASK_FIRST_HOME")
    if not home:
        home = os.path.join(os.path.expanduser("~"), ".claude", "ask-first")
    return os.path.realpath(os.path.abspath(os.path.expanduser(home)))


def sub(name):
    return os.path.join(state_dir(), name)


def norm_path(path):
    """One comparable form of a path: absolute, links resolved, and in lower
    case where the file system usually ignores case (macOS, Windows)."""
    path = os.path.abspath(os.path.expanduser(str(path)))
    try:
        path = os.path.realpath(path)
    except (OSError, ValueError):
        pass
    path = os.path.normcase(path)
    return path.lower() if CASE_BLIND else path


def within(path, folder):
    """True if path is folder or below it. Both must already be normalized."""
    try:
        return os.path.commonpath([path, folder]) == folder
    except ValueError:
        return False


def inside(path, folder):
    return within(norm_path(path), norm_path(folder))


def set_mode(path, mode):
    if os.name == "nt":
        return
    try:
        if stat.S_IMODE(os.stat(path).st_mode) != mode:
            os.chmod(path, mode)
    except OSError:
        pass


def make_private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    set_mode(path, 0o700)


def ensure_dirs():
    make_private_dir(state_dir())
    for name in ("pending", "approved", "used"):
        make_private_dir(sub(name))


# ---------------------------------------------------------------- time

def now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(t):
    return t.isoformat()


def parse_time(text):
    return datetime.fromisoformat(str(text).replace("Z", "+00:00"))


def local_text(t):
    loc = t.astimezone()
    return loc.strftime("%Y-%m-%d %H:%M") + " local time (" + loc.strftime("%z") + ")"


# ---------------------------------------------------------------- files

def write_json_atomic(path, data):
    tmp = path + ".tmp." + secrets.token_hex(4)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def ledger(event, **fields):
    make_private_dir(state_dir())
    entry = {"at": iso(now()), "event": event}
    entry.update(fields)
    line = json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n"
    path = sub("ledger.jsonl")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(line)
    set_mode(path, 0o600)


def ledger_entries():
    path = sub("ledger.jsonl")
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if isinstance(entry, dict):
                yield entry


def approval_open(code, fp):
    """True if the ledger's last word on this code is an approval for this exact
    fingerprint, with no use or expiry after it. A file in approved/ alone is not enough."""
    last = None
    for entry in ledger_entries():
        if entry.get("code") == code and entry.get("event") in ("approved", "used", "expired"):
            last = entry
    return bool(last) and last.get("event") == "approved" and last.get("fingerprint") == fp


def packs_in(folder):
    path = sub(folder)
    if not os.path.isdir(path):
        return []
    out = []
    for name in sorted(os.listdir(path)):
        if not name.endswith(".json"):
            continue
        full = os.path.join(path, name)
        try:
            pack = read_json(full)
        except (OSError, ValueError):
            continue
        if isinstance(pack, dict):
            out.append((full, pack))
    return out


def clean_expired():
    """Remove expired pending and approved packs, with a ledger line each."""
    t = now()
    for folder, key in (("pending", "expires"), ("approved", "use_by")):
        for path, pack in packs_in(folder):
            try:
                expired = t > parse_time(pack[key])
            except (KeyError, ValueError, TypeError):
                expired = True
            if expired:
                try:
                    os.remove(path)
                except OSError:
                    continue
                ledger("expired", code=pack.get("code"), tool=pack.get("tool"),
                       stage=folder, fingerprint=pack.get("fingerprint"))


# ---------------------------------------------------------------- secrets in the ledger

SECRET_PATTERNS = (
    # https://user:token@host and https://token@host: the whole user part.
    (re.compile(r"(\b[A-Za-z][A-Za-z0-9+.-]*://)[^/\s]*@"), r"\1***@"),
    (re.compile(r"(?i)(--(?:password|passwd|token|api-key|apikey|secret)(?:=|\s+))(\S+)"), r"\1***"),
    # curl -u user:pass, --user user:pass: keep the user, mask the password.
    (re.compile(r"(?<!\S)((?:-u|--user)(?:=|\s*)['\"]?[^\s:'\"]*:)([^\s'\"]+)"), r"\1***"),
    # -p value and -pvalue (mysql -pSECRET).
    (re.compile(r"(?<!\S)(-p\s+)(\S+)"), r"\1***"),
    (re.compile(r"(?<!\S)(-p)([^\s-]\S*)"), r"\1***"),
    (re.compile(r"(?i)(\b(?:bearer|basic|token)\s+)(\S+)"), r"\1***"),
    (re.compile(r"(?i)(\b(?:x-)?(?:api[-_]?key|auth[-_]?token|private[-_]?token)\s*:\s*)(\S+)"), r"\1***"),
    (re.compile(r"(?i)([A-Za-z0-9_-]*(?:token|key|secret|password|passwd)=)([^\s&'\"]+)"), r"\1***"),
    # Tokens with a known shape, wherever they stand.
    (re.compile(r"\b(gh[pousr]_|github_pat_|glpat-|npm_|xox[abprs]-|sk-)[A-Za-z0-9_-]{12,}"), r"\1***"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AKIA***"),
)


def mask_secrets(text):
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


# ---------------------------------------------------------------- rules

RULE_KEYS = ("bash", "mcp", "allow")


def load_rules():
    with open(os.path.join(PLUGIN_ROOT, "rules", "default.json"), encoding="utf-8") as f:
        rules = json.load(f)
    owner_path = sub("rules.json")
    owner = {}
    if os.path.exists(owner_path):
        try:
            owner = read_json(owner_path)
            if not isinstance(owner, dict):
                raise ValueError("rules.json must hold a JSON object")
        except (OSError, ValueError) as e:
            warn("could not read " + owner_path + " (" + str(e) + "); using the default rules")
            owner = {}
    return merge_rules(rules, owner)


def rule_list(value, where):
    """Rule objects with a string pattern. Anything else is skipped with a warning."""
    if value is None:
        return []
    if not isinstance(value, list):
        warn(where + " must be a list of rule objects; it was ignored")
        return []
    out = []
    for item in value:
        if isinstance(item, dict) and isinstance(item.get("pattern"), str):
            out.append(item)
        else:
            warn("skipped an entry in " + where + " that is not a rule object with a pattern: "
                 + json.dumps(item, ensure_ascii=True)[:80])
    return out


def merge_rules(base, owner):
    replace = owner.get("replace_defaults") is True
    if "replace_defaults" in owner and not isinstance(owner["replace_defaults"], bool):
        warn("replace_defaults must be true or false; the default rules stay on")
    merged = {}
    for key in RULE_KEYS:
        merged[key] = [] if replace else rule_list(base.get(key), "default " + key)
    merged["valid_minutes"] = base.get("valid_minutes", 60)

    disable = owner.get("disable", [])
    if not isinstance(disable, list):
        warn("disable must be a list of rule names; it was ignored")
        disable = []
    disabled = set()
    for name in disable:
        if isinstance(name, str):
            disabled.add(name)
        else:
            warn("skipped a disable entry that is not a rule name")

    for key in RULE_KEYS:
        items = [r for r in merged[key] if r.get("name") not in disabled]
        for rule in rule_list(owner.get(key), "rules.json " + key):
            name = rule.get("name")
            if isinstance(name, str):
                items = [r for r in items if r.get("name") != name]
            items.append(rule)
        merged[key] = items

    if "valid_minutes" in owner:
        vm = owner["valid_minutes"]
        if isinstance(vm, (int, float)) and not isinstance(vm, bool) and math.isfinite(vm) and 0 < vm <= 10 ** 6:
            merged["valid_minutes"] = vm
        else:
            warn("valid_minutes must be a positive number of minutes; using " + str(merged["valid_minutes"]))
    return merged


def compiled(rules, key):
    out = []
    for rule in rules.get(key, []):
        if not isinstance(rule, dict):
            continue
        try:
            out.append((str(rule.get("name", "?")), re.compile(rule["pattern"]), rule))
        except (KeyError, re.error, TypeError) as e:
            warn("skipping rule " + str(rule.get("name")) + " in " + key + ": " + str(e))
    return out


# ---------------------------------------------------------------- time budget

# The hook has 10 seconds. Checking a call may use this many; past it the call is denied.
CHECK_SECONDS = 4.0
_deadline = None


class TooSlow(Exception):
    """Checking a call took longer than CHECK_SECONDS."""


def check_budget():
    if _deadline is not None and time.monotonic() > _deadline:
        raise TooSlow("checking this call took longer than " + str(CHECK_SECONDS) + " seconds")


# ---------------------------------------------------------------- shell parsing

PUNCT = set(";&|()<>\n")
# Shell operators, longest first. A run of punctuation from the tokenizer is split into these.
OPERATORS = ("&>>", "<<<", "<<-", "&>", ">>", ">|", ">&", "<&", "<<", "<>", "<(", ">(", "||", "&&",
             ";;", ";&", "|&", ">", "<", "|", "&", ";", "(", ")", "\n")
# Operators that end one command and start the next (<( and >( start a command inside).
SEPARATOR_OPS = frozenset(("||", "&&", ";;", ";&", "|&", "|", "&", ";", "(", ")", "\n", "<(", ">("))
REDIRECT_OPS = frozenset(OPERATORS) - SEPARATOR_OPS
ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SHELLS = ("bash", "sh", "zsh", "dash", "ksh", "fish")
# Shell words that can stand before a command: if x; then git push; fi
RESERVED = {"if", "then", "do", "else", "elif", "while", "until", "!", "{", "("}
# An odd number of backslashes before a line end joins the two lines into one.
CONTINUATION = re.compile(r"(?<!\\)((?:\\\\)*)\\\r?\n")

# Wrappers that run the command after them. The value lists options that take an argument.
WRAPPERS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-U", "-r", "-t", "-D", "-R", "-T"},
    "env": {"-u", "-C", "-S", "-P"},
    "command": set(),
    "builtin": set(),
    "exec": {"-a"},
    "nohup": set(),
    "time": {"-f", "-o"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p"},
    "caffeinate": {"-t", "-w"},
    "xargs": {"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-J", "-R", "-S"},
    "npx": {"-p", "--package", "-c"},
    "bunx": {"-p", "--package"},
    "stdbuf": {"-i", "-o", "-e"},
    "doas": {"-u", "-C"},
}
WRAPPERS_WITH_FIRST_ARG = {"timeout": {"-s", "-k", "--signal", "--kill-after"}}

GIT_OPTS_WITH_ARG = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path",
                     "--config-env", "--super-prefix", "--list-cmds"}


def base_name(word):
    """The program name of a command word: no folder, no .exe on Windows."""
    name = re.split(r"[\\/]", word)[-1]
    low = name.lower()
    for ext in (".exe", ".cmd", ".bat"):
        if low.endswith(ext):
            return name[:-len(ext)]
    return name


def join_continuations(cmd):
    """rm \\<newline> -rf build is one command: rm -rf build."""
    return CONTINUATION.sub(r"\1", cmd)


def strip_heredocs(cmd):
    """Cut heredoc bodies (the lines after <<EOF up to EOF) and comments out of cmd, so
    text in them is not read as commands and quotes in them cannot hide the commands
    after them. Returns (cmd without them, [(body, expands)]); expands is True when the
    delimiter is unquoted, so $(...) in the body runs.

    Not heredocs: << inside $((...)) or ((...)), and << in a comment. A heredoc whose end
    line never comes is put back and read as commands."""
    if "<<" not in cmd and "#" not in cmd:
        return cmd, []
    out, bodies, pending = [], [], []
    i, n = 0, len(cmd)
    quote = None
    while i < n:
        c = cmd[i]
        if quote == "'":
            out.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(cmd[i:i + 2])
            i += 2
            continue
        if quote == '"':
            out.append(c)
            if c == '"':
                quote = None
            i += 1
            continue
        if c in "'\"":
            quote = c
            out.append(c)
            i += 1
            continue
        if c == "#" and (i == 0 or cmd[i - 1] in " \t\n;&|()<>"):
            end = cmd.find("\n", i)
            i = n if end == -1 else end  # a comment runs to the end of its line
            continue
        if cmd.startswith("$((", i) or cmd.startswith("((", i):
            # Arithmetic: 1<<2 is a shift, not a heredoc. Copy it as it is.
            j = i + (3 if c == "$" else 2)
            depth = 2
            while j < n and depth:
                if cmd[j] == "(":
                    depth += 1
                elif cmd[j] == ")":
                    depth -= 1
                j += 1
            out.append(cmd[i:j])
            i = j
            continue
        if c == "<" and cmd.startswith("<<", i) and not cmd.startswith("<<<", i):
            j = i + 2
            dash = j < n and cmd[j] == "-"
            if dash:
                j += 1
            while j < n and cmd[j] in " \t":
                j += 1
            word, quoted, wq, m = [], False, None, j
            while m < n:
                ch = cmd[m]
                if wq:
                    if ch == wq:
                        wq = None
                    else:
                        word.append(ch)
                    m += 1
                    continue
                if ch in "'\"":
                    wq, quoted = ch, True
                    m += 1
                    continue
                if ch == "\\" and m + 1 < n:
                    word.append(cmd[m + 1])
                    quoted = True
                    m += 2
                    continue
                if ch in " \t\n;&|<>()":
                    break
                word.append(ch)
                m += 1
            if word:
                pending.append(("".join(word), dash, not quoted))
                out.append(cmd[i:m])
                i = m
                continue
            out.append("<<")
            i += 2
            continue
        if c == "\n" and pending:
            out.append("\n")
            i += 1
            start, taken, complete = i, [], True
            for delim, dash, expands in pending:
                lines, found = [], False
                while i < n:
                    end = cmd.find("\n", i)
                    line = cmd[i:] if end == -1 else cmd[i:end]
                    i = n if end == -1 else end + 1
                    check = line.lstrip("\t") if dash else line
                    if check.rstrip("\r") == delim:
                        found = True
                        break
                    lines.append(line)
                if not found:
                    complete = False
                    break
                taken.append(("\n".join(lines), expands))
            pending = []
            if complete:
                bodies.extend(taken)
            else:
                i = start  # no end line: put the lines back and read them as commands
            continue
        out.append(c)
        i += 1
    return "".join(out), bodies


def find_substitutions(cmd):
    """Return the inner text of every $(...) and `...` in cmd (not inside single quotes)."""
    found = []
    i, n = 0, len(cmd)
    in_single = False
    while i < n:
        c = cmd[i]
        if in_single:
            if c == "'":
                in_single = False
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if c == "'":
            in_single = True
            i += 1
            continue
        if c == "$" and i + 1 < n and cmd[i + 1] == "(":
            depth, j = 1, i + 2
            while j < n and depth:
                if cmd[j] == "(":
                    depth += 1
                elif cmd[j] == ")":
                    depth -= 1
                j += 1
            found.append(cmd[i + 2:j - 1] if depth == 0 else cmd[i + 2:])
            i = i + 2
            continue
        if c == "`":
            j = cmd.find("`", i + 1)
            if j == -1:
                found.append(cmd[i + 1:])
                break
            found.append(cmd[i + 1:j])
            i = j + 1
            continue
        i += 1
    return found


def split_operators(tok):
    out, i = [], 0
    while i < len(tok):
        for op in OPERATORS:
            if tok.startswith(op, i):
                out.append(op)
                i += len(op)
                break
        else:
            out.append(tok[i])
            i += 1
    return out


def tokenize(cmd):
    lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|()<>\n")
    lex.whitespace = " \t\r"
    lex.commenters = ""
    lex.whitespace_split = True
    out = []
    for tok in lex:
        if tok and all(c in PUNCT for c in tok):
            out.extend(split_operators(tok))
        else:
            out.append(tok)
    return out


def is_separator(tok):
    """;, &&, ||, |, &, (, ), newline, and <( or >( that start a command inside."""
    return tok in SEPARATOR_OPS


def is_redirect(tok):
    """>, >>, >|, <, &>, >&, <<, <<<, <> ..."""
    return tok in REDIRECT_OPS


def split_segments(tokens):
    segs, cur = [], []
    for tok in tokens:
        if is_separator(tok):
            if cur:
                segs.append(cur)
            cur = []
        else:
            cur.append(tok)
    if cur:
        segs.append(cur)
    return segs


def split_redirections(seg):
    """Take redirections out of a command, wherever they sit: >log git push.
    Returns the remaining words and the targets of output redirections."""
    words, outputs = [], []
    i = 0
    while i < len(seg):
        tok = seg[i]
        if is_redirect(tok):
            if words and words[-1].isdigit():
                words.pop()  # the 2 in 2>file
            target = seg[i + 1] if i + 1 < len(seg) else ""
            if ">" in tok:
                outputs.append(target)
            i += 2
            continue
        words.append(tok)
        i += 1
    return words, outputs


def strip_wrappers(tokens):
    """Drop env assignments, leading shell words (if, then, do, !, {) and wrappers such as sudo, env, xargs."""
    toks = list(tokens)
    changed = True
    while toks and changed:
        changed = False
        while toks and (ENV_ASSIGN.match(toks[0]) or toks[0] in RESERVED):
            toks.pop(0)
            changed = True
        if not toks:
            break
        head = base_name(toks[0])
        if head in WRAPPERS or head in WRAPPERS_WITH_FIRST_ARG:
            with_arg = WRAPPERS[head] if head in WRAPPERS else WRAPPERS_WITH_FIRST_ARG[head]
            toks.pop(0)
            while toks and (toks[0].startswith("-") or (head == "env" and ENV_ASSIGN.match(toks[0]))):
                opt = toks.pop(0)
                if opt == "--":
                    break
                if opt in with_arg and toks:
                    toks.pop(0)
            if head in WRAPPERS_WITH_FIRST_ARG and toks:
                toks.pop(0)  # the duration
            changed = True
    return toks


def normalize(tokens):
    """One plain string per command, for the rules: program name first, git global options dropped."""
    if not tokens:
        return ""
    toks = [base_name(tokens[0])] + list(tokens[1:])
    if toks[0] == "git":
        rest = toks[1:]
        while rest and rest[0].startswith("-"):
            opt = rest.pop(0)
            if opt in GIT_OPTS_WITH_ARG and rest:
                rest.pop(0)
        toks = ["git"] + rest
    return " ".join(toks)


def decode_powershell(text):
    try:
        return base64.b64decode(text, validate=False).decode("utf-16-le")
    except (ValueError, UnicodeDecodeError):
        return None


def nested_commands(tokens):
    """Command strings run by this command: sh -c '...', eval ..., find -exec ...,
    and on Windows cmd /c ..., pwsh -c ..., powershell -EncodedCommand ..., iex ..."""
    out = []
    if not tokens:
        return out
    head = base_name(tokens[0])
    low = head.lower()
    if head in SHELLS:
        for i, tok in enumerate(tokens[1:], start=1):
            if tok.startswith("-") and "c" in tok[1:] and not tok.startswith("--") and i + 1 < len(tokens):
                out.append(tokens[i + 1])
                break
    if head == "eval" or low in ("iex", "invoke-expression"):
        out.append(" ".join(tokens[1:]))
    if low == "cmd":
        for i, tok in enumerate(tokens[1:], start=1):
            if tok.lower() in ("/c", "/k", "/r"):
                out.append(" ".join(tokens[i + 1:]))
                break
    if low in ("pwsh", "powershell"):
        for i, tok in enumerate(tokens[1:], start=1):
            t = tok.lower()
            if t in ("-c", "-command") or (len(t) >= 4 and "-command".startswith(t)):
                out.append(" ".join(tokens[i + 1:]))
                break
            if (t in ("-e", "-ec") or (len(t) >= 4 and "-encodedcommand".startswith(t))) and i + 1 < len(tokens):
                decoded = decode_powershell(tokens[i + 1])
                if decoded:
                    out.append(decoded)
                break
    for i, tok in enumerate(tokens):
        if tok in ("-exec", "-execdir", "-ok", "-okdir"):
            j = i + 1
            part = []
            while j < len(tokens) and tokens[j] not in (";", "+", r"\;"):
                part.append(tokens[j])
                j += 1
            if part:
                out.append(" ".join(shlex.quote(p) for p in part))
    return out


def prepare(cmd):
    """The command text as the shell reads it: heredoc bodies cut out, continued lines joined."""
    text, bodies = strip_heredocs(cmd)
    return join_continuations(text), bodies


def simple_commands(cmd, depth=0):
    """Every simple command in cmd as (words, output redirection targets), wrappers dropped.
    Raises ValueError if it cannot be parsed."""
    if depth > 6:
        raise ValueError("nested too deep")
    check_budget()
    text, bodies = prepare(cmd)
    out = []
    for body, expands in bodies:
        if expands:
            for inner in find_substitutions(join_continuations(body)):
                out.extend(simple_commands(inner, depth + 1))
    for inner in find_substitutions(text):
        out.extend(simple_commands(inner, depth + 1))
    for seg in split_segments(tokenize(text)):
        words, outputs = split_redirections(seg)
        words = strip_wrappers(words)
        if not words and not outputs:
            continue
        out.append((words, outputs))
        for inner in nested_commands(words):
            out.extend(simple_commands(inner, depth + 1))
    return out


def bash_commands(cmd):
    """Every simple command in cmd, normalized. Raises ValueError if it cannot be parsed."""
    return [normalize(words) for words, _ in simple_commands(cmd) if words]


def match_bash(command, rules):
    """Return (rule_name, matched_text) or None."""
    guards = compiled(rules, "bash")
    allows = [(n, p) for n, p, r in compiled(rules, "allow") if r.get("for", "both") in ("bash", "both")]
    try:
        commands = bash_commands(command)
    except ValueError:
        # Could not parse (for example an unbalanced quote). Guard if any rule
        # matches anywhere in the raw text, without its start anchor.
        flat = " ".join(join_continuations(command).split())
        for name, pat, rule in guards:
            loose = rule["pattern"][1:] if rule["pattern"].startswith("^") else rule["pattern"]
            loose = loose.replace("(?i)^", "(?i)", 1)
            try:
                if re.search(loose, flat):
                    return name, flat
            except re.error:
                continue
        return None
    for text in commands:
        if any(p.search(text) for _, p in allows):
            continue
        for name, pat, _ in guards:
            if pat.search(text):
                return name, text
    return None


# ---------------------------------------------------------------- MCP parsing

def mcp_tool_part(tool_name):
    part = tool_name.rsplit("__", 1)[-1]
    part = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", part)
    part = re.sub(r"[^A-Za-z0-9]+", "_", part)
    return part.strip("_").lower()


def match_mcp(tool_name, rules):
    part = mcp_tool_part(tool_name)
    for _, pat, rule in compiled(rules, "allow"):
        if rule.get("for", "both") in ("mcp", "both") and pat.search(part):
            return None
    for name, pat, _ in compiled(rules, "mcp"):
        if pat.search(part):
            return name, part
    return None


def shell_command(tool_name, tool_input):
    """The shell command a call runs, or None if it runs none."""
    if tool_name in SHELL_TOOLS:
        cmd = tool_input.get("command")
        return "" if cmd is None else str(cmd)
    if not (tool_name.startswith("mcp__") and MCP_SHELL_SUFFIX.search(mcp_tool_part(tool_name))):
        return None
    for field in MCP_SHELL_FIELDS:
        cmd = tool_input.get(field)
        if isinstance(cmd, list) and cmd and all(isinstance(c, str) for c in cmd):
            cmd = " ".join(shlex.quote(c) for c in cmd)
        if isinstance(cmd, str):
            for extra in ("args", "arguments", "argv"):
                more = tool_input.get(extra)
                if isinstance(more, list) and all(isinstance(c, str) for c in more):
                    cmd += " " + " ".join(shlex.quote(c) for c in more)
                    break
            return cmd
    return None


# ---------------------------------------------------------------- self protection

# Commands that only read files. Anything else is treated as able to write.
READERS = frozenset((
    "cat", "less", "more", "head", "tail", "ls", "stat", "file", "wc", "grep", "egrep", "fgrep", "rg",
    "diff", "cmp", "md5", "md5sum", "shasum", "sha1sum", "sha256sum", "cksum", "jq", "du",
    "realpath", "readlink", "basename", "dirname", "test", "[", "[[", "echo", "printf", "pwd", "cd",
    "pushd", "popd", "type", "which", "od", "hexdump", "strings", "nl", "cut", "tr", "column",
    "true", "false",
))
FIND_ACTIONS = frozenset(("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0",
                          "-fprintf", "-fls"))
# Commands that delete every path they name, so naming a parent folder counts too.
REMOVERS = frozenset(("rm", "rmdir", "unlink"))
# Commands that copy, move or link their sources into a destination (the last path, or -t DIR).
COPIERS = frozenset(("cp", "mv", "rsync", "ditto", "ln", "install", "scp"))
# Commands that unpack an archive into a folder given with -C / --directory / -d.
EXTRACTORS = frozenset(("tar", "bsdtar", "gtar", "unzip"))
# MCP tool names that only read, for self protection: read_text_file, directory_tree.
READING_NAME = re.compile(r"^(get|list|search|read|fetch|find|view|show|count|describe|check|stat)(_|$)|(^|_)tree$")
WRITING_WORD = re.compile(r"(^|_)(and|then|or|write|edit|create|update|delete|remove|move|rename|copy|set|put|"
                          r"upload|append|save|patch|replace|insert|make|mkdir|touch|chmod|chown|run|exec|"
                          r"execute|apply|import|restore|sync|link)(_|$)")
GLOB_LIMIT = 200       # paths one wildcard may expand to
GLOB_NAMES = 2000      # folder entries one wildcard may look at


def protected_folders():
    return [state_dir(), PLUGIN_ROOT]


def squash(text):
    """Lower case, forward slashes, and //, /./ and x/../ folded, so spellings compare equal."""
    t = re.sub(r"/{2,}", "/", text.replace("\\", "/").lower())
    prev = None
    while prev != t:
        prev = t
        t = t.replace("/./", "/")
        t = re.sub(r"/(?!\.\.?/)[^/]+/\.\./", "/", t)
    return t


def protected_marks():
    """Every spelling of the protected folders that a command might use, squashed."""
    home = os.path.expanduser("~")
    env_home = os.environ.get("ASK_FIRST_HOME")
    default_home = os.path.join(home, ".claude", "ask-first")
    raw = {state_dir(), PLUGIN_ROOT, os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
           os.path.abspath(os.path.expanduser(env_home or default_home))}
    if env_home:
        raw.add(env_home)
    homes = {home, os.path.realpath(home)}
    for path in list(raw):
        for h in homes:
            if h and path.lower().startswith(h.lower() + os.sep):
                rest = path[len(h):]
                raw.update({"~" + rest, "$home" + rest, "${home}" + rest})
    marks = set()
    for mark in raw:
        mark = squash(mark).rstrip("/")
        if len(mark) >= 3:
            marks.add(mark)
            drive = re.match(r"^([a-z]):/", mark)
            if drive:
                marks.add("/" + drive.group(1) + mark[2:])  # Git Bash spelling: /c/Users/...
    return sorted(marks, key=len, reverse=True)


def mark_hit(text, marks):
    """The first protected spelling that appears in text as a whole path part."""
    low = squash(text)
    for mark in marks:
        i = low.find(mark)
        while i != -1:
            end = i + len(mark)
            if end == len(low) or not (low[end].isalnum() or low[end] in "_.-"):
                return mark
            i = low.find(mark, i + 1)
    return None


def expand_vars(text):
    """Expand ~, $HOME, $ASK_FIRST_HOME and $CLAUDE_PLUGIN_ROOT, the variables a path to Ask First would use."""
    values = {"HOME": os.path.expanduser("~"), "ASK_FIRST_HOME": state_dir(), "CLAUDE_PLUGIN_ROOT": PLUGIN_ROOT}

    def one(m):
        return values.get(m.group(1) or m.group(2), m.group(0))

    text = re.sub(r"\$\{(\w+)\}|\$(\w+)", one, text)
    if text.startswith("~"):
        text = os.path.expanduser(text)
    return text


def resolve(word, here):
    text = expand_vars(word)
    return text if os.path.isabs(text) else os.path.join(here, text)


def has_magic(text):
    return any(c in text for c in "*?[")


def glob_match(name, pattern):
    """One path part against one wildcard part, as the shell does: * and ? do not match a leading dot."""
    if name.startswith(".") and not pattern.startswith("."):
        return False
    return fnmatch.fnmatchcase(name, pattern)


def path_parts(path):
    drive, rest = os.path.splitdrive(path)
    return [drive + os.sep] + [p for p in re.split(r"[\\/]+", rest) if p]


def folder_hit(npath, folders, parents):
    for folder in folders:
        if within(npath, folder) or (parents and within(folder, npath)):
            return folder
    return None


def pattern_hit(pattern, folders, parents):
    """The protected folder a wildcard path can name (or, with parents, sit above), found
    by comparing names only, with no file access: ~/.claude/ask-*/approved/X.json."""
    parts = path_parts(os.path.abspath(pattern))
    k = next((i for i, p in enumerate(parts) if has_magic(p)), None)
    if k is None:
        return None
    prefix = path_parts(norm_path(os.path.join(*parts[:k])))
    rest = [p.lower() if CASE_BLIND else p for p in parts[k:]]
    for folder in folders:
        fparts = path_parts(folder)
        if fparts[:len(prefix)] != prefix:
            continue
        below = fparts[len(prefix):]
        n = min(len(rest), len(below))
        if all(glob_match(below[i], rest[i]) for i in range(n)):
            if len(rest) >= len(below) or parents:
                return folder
    return None


def bounded_glob(pattern):
    """What a wildcard path expands to on disk, with a cap on the folders it reads.
    Used to see through links; pattern_hit already covers names."""
    parts = path_parts(os.path.abspath(pattern))
    paths, budget = [parts[0]], GLOB_NAMES
    for comp in parts[1:]:
        if not has_magic(comp):
            paths = [os.path.join(p, comp) for p in paths]
            continue
        want = comp.lower() if CASE_BLIND else comp
        found = []
        for p in paths:
            check_budget()
            try:
                with os.scandir(p) as entries:
                    for entry in entries:
                        budget -= 1
                        if budget < 0:
                            return []
                        name = entry.name.lower() if CASE_BLIND else entry.name
                        if glob_match(name, want):
                            found.append(os.path.join(p, entry.name))
                            if len(found) >= GLOB_LIMIT:
                                break
            except OSError:
                continue
            if len(found) >= GLOB_LIMIT:
                break
        paths = found
        if not paths:
            return []
    return paths


def word_target(word, here, folders, marks, parents=False):
    """The protected folder (or spelling of it) that a shell word names, or None."""
    check_budget()
    hit = mark_hit(word, marks)
    if hit:
        return hit
    candidates = [word]
    if "=" in word:
        candidates.append(word.split("=", 1)[1])  # --out=path, VAR=path
    for cand in candidates:
        text = expand_vars(cand)
        hit = mark_hit(text, marks)
        if hit:
            return hit
        low = text.lower()
        if "$" in text and ("ask-first" in low or "ask_first" in low):
            return text  # a path built from a variable Ask First cannot read
        if not text or len(text) > 4096:
            continue
        full = text if os.path.isabs(text) else os.path.join(here, text)
        hit = folder_hit(norm_path(full), folders, parents)
        if hit:
            return hit
        if has_magic(text):
            hit = pattern_hit(full, folders, parents)
            if hit:
                return hit
            for path in bounded_glob(full):
                hit = folder_hit(norm_path(path), folders, parents)
                if hit:
                    return hit
    return None


def operands(words):
    """(sources, destination) of a copy, move or link: the last path, or -t DIR."""
    target, positional, options_done = None, [], False
    i = 1
    while i < len(words):
        w = words[i]
        if not options_done and w == "--":
            options_done = True
        elif not options_done and w in ("-t", "--target-directory") and i + 1 < len(words):
            target = words[i + 1]
            i += 1
        elif not options_done and w.startswith("--target-directory="):
            target = w.split("=", 1)[1]
        elif options_done or not w.startswith("-"):
            positional.append(w)
        i += 1
    if target is not None:
        return positional, target
    if len(positional) >= 2:
        return positional[:-1], positional[-1]
    return positional, None


def lands_in(sources, dest, here, folders, marks):
    """The protected folder a copy, move or link reaches: the destination is in it, or the
    destination is a folder above it and a source would land on it (cp -R ./ask-first ~/.claude)."""
    hit = word_target(dest, here, folders, marks)
    if hit:
        return hit
    ndest = norm_path(resolve(dest, here))
    for folder in folders:
        if folder == ndest or not within(folder, ndest):
            continue
        next_name = path_parts(folder)[len(path_parts(ndest))]
        for src in sources:
            text = expand_vars(src)
            if text.endswith(("/", "\\", "/.", "\\.")):
                return folder  # copies the contents: names unknown
            name = re.split(r"[\\/]", text.rstrip("/\\"))[-1]
            name = name.lower() if CASE_BLIND else name
            if not name or name in (".", ".."):
                return folder
            if glob_match(next_name, name):
                return folder
    return None


def extract_dir(head, words):
    """The folder an archive is unpacked into, when the command names one."""
    if head == "unzip":
        for i, w in enumerate(words):
            if w == "-d" and i + 1 < len(words):
                return words[i + 1]
        return None
    extracting = any(w in ("--extract", "--get") or (re.fullmatch(r"-?[A-Za-z]+", w) and "x" in w
                     and not w.startswith("--")) for w in words[1:2] + [w for w in words[2:] if w.startswith("-")])
    if not extracting:
        return None
    for i, w in enumerate(words):
        if w in ("-C", "--directory") and i + 1 < len(words):
            return words[i + 1]
        if w.startswith("--directory="):
            return w.split("=", 1)[1]
    return None


def is_reader(head, words, here, folders, marks):
    if head == "find":
        return not any(w in FIND_ACTIONS for w in words[1:])
    if head == "rg" and any(w == "--pre" or w.startswith("--pre=") for w in words[1:]):
        return False  # runs a program on every file it reads
    if head == "cp":
        # A hard link (cp -l) to a file in the folder would let a later write reach it unseen.
        if any(w == "--link" or (w.startswith("-") and not w.startswith("--") and "l" in w[1:])
               for w in words[1:]):
            return False
        return True  # where it writes is checked by lands_in
    return head in READERS


def change_dir(head, words, here, oldpwd, stack):
    """Follow cd, pushd and popd, so later relative paths resolve where the shell would be."""
    args = list(words[1:])
    while args and args[0].startswith("-") and args[0] != "-":
        if args.pop(0) == "--":
            break
    if head == "popd":
        return (stack.pop() if stack else here), here
    dest = args[0] if args else ("~" if head == "cd" else None)
    if dest is None:
        return here, oldpwd
    if dest == "-":
        return (oldpwd or here), here
    if head == "pushd":
        stack.append(here)
    return resolve(dest, here), here


def shell_touches_ask_first(command, cwd):
    """A reason if a shell command could write to, move or delete Ask First's own
    folders (the state folder and the plugin folder), or run the plugin's own code.
    Commands that only read them pass."""
    folders = [norm_path(f) for f in protected_folders()]
    marks = protected_marks()
    try:
        parts = simple_commands(command)
    except ValueError:
        hit = mark_hit(join_continuations(command), marks)
        return ("a command Ask First could not read that names " + hit) if hit else None
    here = cwd or os.getcwd()
    oldpwd, stack = None, []
    named, runs = None, None
    for _, bodies in [prepare(command)]:
        for body, _ in bodies:
            hit = mark_hit(body, marks)  # python3 - <<EOF ... open("~/.claude/ask-first/...")
            if hit:
                named = hit
    for words, outputs in parts:
        for target in outputs:
            hit = word_target(target, here, folders, marks)
            if hit:
                return "a redirection that writes into " + hit
        head = base_name(words[0]) if words else ""
        if head in COPIERS:
            sources, dest = operands(words)
            if dest is not None:
                hit = lands_in(sources, dest, here, folders, marks)
                if hit:
                    return "a copy, move or link into " + hit
        if head in EXTRACTORS:
            target = extract_dir(head, words)
            if target is not None:
                ntarget = norm_path(resolve(target, here))
                hit = folder_hit(ntarget, folders, parents=True)
                if hit:
                    return "an archive unpacked into or above " + hit
        moved = set(operands(words)[0]) if head == "mv" else set()
        for word in words:
            hit = word_target(word, here, folders, marks, parents=head in REMOVERS or word in moved)
            if hit:
                named = named or hit
                break
        if head in ("cd", "pushd", "popd"):
            here, oldpwd = change_dir(head, words, here, oldpwd, stack)
        if words and not is_reader(head, words, here, folders, marks):
            runs = runs or head
    if named and runs:
        return ("a command that runs " + runs + " in a line that names " + named
                + " (reading these folders with cat, ls, grep and the like is fine, as a command of its own)")
    return None


STATUS_COMMAND = re.compile(r'\s*python3 -I "([^"$`;&|<>()\n]+)[/\\]scripts[/\\]gate\.py" status\s*')


def is_status_command(command):
    m = STATUS_COMMAND.fullmatch(command)
    if not m:
        return False
    root = m.group(1)
    if "\\" in root and sys.platform != "win32":
        return False
    return norm_path(root) == norm_path(PLUGIN_ROOT)


def pending_codes():
    try:
        names = os.listdir(sub("pending"))
    except OSError:
        return []
    return [n[:-5] for n in names if n.endswith(".json") and re.fullmatch(r"[A-Z]{%d}" % CODE_LENGTH, n[:-5])]


def call_text(tool_name, tool_input):
    """The text of a call that could carry a reply onward (a command, file content, any other input)."""
    if tool_name == "Bash":
        return str(tool_input.get("command", ""))
    if tool_name in FILE_TOOLS:
        parts = [tool_input.get(k) for k in ("content", "new_string", "new_source", "old_string")]
        for edit in tool_input.get("edits") or []:
            if isinstance(edit, dict):
                parts.append(edit.get("new_string"))
        return "\n".join(str(p) for p in parts if p)
    return json.dumps(tool_input, ensure_ascii=False)


def carries_pending_code(tool_name, tool_input):
    """A waiting code inside a tool call means the agent is passing a yes along (for
    example `claude -p "yes, code ABCDEF"`, or a scheduled prompt)."""
    codes = pending_codes()
    if not codes:
        return None
    m = re.search(r"\b(" + "|".join(codes) + r")\b", call_text(tool_name, tool_input), re.IGNORECASE)
    return m.group(1).upper() if m else None


def strings_in(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings_in(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings_in(v)


def reading_name(part):
    return bool(READING_NAME.search(part)) and not WRITING_WORD.search(part)


def self_protect(tool_name, tool_input, cwd, command):
    """Return a short reason if the call changes Ask First itself, else None."""
    code = carries_pending_code(tool_name, tool_input)
    if code:
        return "a call that holds the waiting code " + code + "; only the owner types a code"
    if tool_name in FILE_TOOLS:
        target = tool_input.get("file_path") or tool_input.get("notebook_path") or ""
        if target:
            full = os.path.expanduser(str(target))
            if not os.path.isabs(full):
                full = os.path.join(cwd or os.getcwd(), full)
            for folder in protected_folders():
                if inside(full, folder):
                    return "a file edit inside " + folder
        return None
    if command is not None:
        if tool_name in SHELL_TOOLS and is_status_command(command):
            return None
        why = shell_touches_ask_first(command, cwd)
        if why or not tool_name.startswith("mcp__"):
            return why
    if tool_name.startswith("mcp__"):
        if reading_name(mcp_tool_part(tool_name)):
            return None
        rest = {k: v for k, v in tool_input.items() if not (command is not None and k in MCP_SHELL_FIELDS)}
        folders = [norm_path(f) for f in protected_folders()]
        marks = protected_marks()
        for text in strings_in(rest):
            hit = mark_hit(text, marks)
            if not hit and re.match(r"^(~|/|\\|\$|[A-Za-z]:[\\/])", text):
                # A path by itself: resolve it (~/.claude//ask-first, /x/../.claude/ask-first).
                hit = word_target(text, cwd or os.getcwd(), folders, marks)
            if hit:
                return "a tool input that names " + hit
    return None


# ---------------------------------------------------------------- packs

def fingerprint_input(tool_name, tool_input):
    """The part of the input that decides what happens.

    For shell tools that is the command (and background flag): the description
    and timeout fields are free text the agent rewrites on every try.
    """
    if tool_name in SHELL_TOOLS:
        out = {"command": tool_input.get("command", "")}
        if tool_input.get("run_in_background"):
            out["run_in_background"] = True
        if tool_name == "Monitor" and "ws" in tool_input:
            out["ws"] = tool_input["ws"]
        return out
    return tool_input


def fingerprint(tool_name, tool_input, cwd):
    canon = json.dumps({"tool": tool_name, "input": fingerprint_input(tool_name, tool_input), "cwd": cwd},
                       sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def cut(text):
    if len(text) <= RENDER_LIMIT:
        return text
    return text[:RENDER_LIMIT] + " [cut here: full length " + str(len(text)) + " characters]"


def render(tool_name, tool_input, cwd):
    if tool_name in SHELL_TOOLS:
        lines = [] if tool_name == "Bash" else ["Tool: " + tool_name]
        lines += ["Command:", "  " + cut(str(tool_input.get("command", ""))).replace("\n", "\n  "),
                  "Folder: " + str(cwd)]
        if tool_input.get("run_in_background"):
            lines.append("Runs in the background: yes")
        return "\n".join(lines)
    lines = ["Tool: " + tool_name]
    if not tool_input:
        lines.append("(no input fields)")
    for key in sorted(tool_input):
        value = tool_input[key]
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
        lines.append(key + ": " + cut(text))
    return "\n".join(lines)


def short(tool_name, tool_input):
    """The action for the ledger: the command (secrets masked), cut to 200 characters."""
    command = shell_command(tool_name, tool_input)
    if command is None:
        text = tool_name
    elif tool_name == "Bash":
        text = command
    else:
        text = tool_name + ": " + command
    text = mask_secrets(" ".join(text.split()))
    return text if len(text) <= ACTION_LIMIT else text[:ACTION_LIMIT] + "..."


def new_code():
    taken = set()
    for folder in ("pending", "approved", "used"):
        if os.path.isdir(sub(folder)):
            taken.update(n[:-5] for n in os.listdir(sub(folder)) if n.endswith(".json"))
    while True:
        code = "".join(secrets.choice(ALPHABET) for _ in range(CODE_LENGTH))
        if code not in taken:
            return code


def ask_reason(pack, reused):
    t = parse_time(pack["expires"])
    minutes = max(0, int((t - now()).total_seconds() // 60))
    code = pack["code"]
    head = "Ask First: this action needs the owner's yes before it runs (rule: " + pack["rule"] + ")."
    if reused:
        head += " It is the same action as before, so the code is the same."
    return "\n".join([
        head,
        "Show the owner exactly this, in full:",
        "",
        pack["rendered"],
        "Code: " + code,
        "Expires: " + local_text(t) + ", in about " + str(minutes) + " minutes",
        "To approve, the owner types only this, as the whole message: yes, code " + code,
        "",
        "Then stop and wait for the owner's reply. Do not retry this call, reword it, split it "
        "or try another route to the same result before the owner answers. Only the owner's own "
        "typed message can approve it. After an approval, retry this exact call once, unchanged; "
        "any change needs a new yes.",
    ])


def deny(reason):
    """Deny the call. ASCII JSON, so no console encoding can break it; if even that
    cannot be written, exit 2, which also blocks the call."""
    text = json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }}, ensure_ascii=True)
    try:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
        return 0
    except Exception:  # noqa: BLE001
        try:
            sys.stderr.write(reason.encode("ascii", "replace").decode("ascii") + "\n")
        except Exception:  # noqa: BLE001
            pass
        return 2


def warn(text):
    try:
        print("ask-first: " + text, file=sys.stderr)
    except Exception:  # noqa: BLE001
        pass


# ---------------------------------------------------------------- pre

def fails_closed(tool_name):
    """Calls that are denied when Ask First cannot check them."""
    return tool_name in SHELL_TOOLS or tool_name in FILE_TOOLS or tool_name.startswith("mcp__")


def internal_error_deny(e):
    return deny("Ask First: blocked. Ask First hit an internal error while checking this call ("
                + type(e).__name__ + ": " + str(e) + "), so it is blocked to be safe. Tell the owner; "
                "do not try another route.")


def unreadable_deny(what):
    return deny("Ask First: blocked. The hook input could not be read (" + what + "), so Ask First cannot "
                "check this call. Tell the owner; do not try another route.")


def cmd_pre(data):
    global _deadline
    tool_name = data.get("tool_name")
    tool_input = data.get("tool_input")
    if not isinstance(tool_name, str):
        return unreadable_deny("no tool_name")
    if tool_name in READ_TOOLS:
        return 0
    if not isinstance(tool_input, dict):
        if fails_closed(tool_name):
            return deny("Ask First: blocked. The hook input for " + tool_name + " has no readable "
                        "tool_input, so Ask First cannot check it. Tell the owner; do not try another route.")
        warn("hook input has no tool_input; letting the call through")
        return 0
    cwd = data.get("cwd") or ""
    if not isinstance(cwd, str):
        cwd = str(cwd)
    _deadline = time.monotonic() + CHECK_SECONDS
    try:
        return check_call(tool_name, tool_input, cwd)
    except Exception as e:  # noqa: BLE001
        return internal_error_deny(e)
    finally:
        _deadline = None


def check_call(tool_name, tool_input, cwd):
    command = shell_command(tool_name, tool_input)
    is_mcp = tool_name.startswith("mcp__")
    if command is None and tool_name not in FILE_TOOLS and not is_mcp:
        # Tools that hand text onward (Agent, Task, SendMessage, CronCreate, ScheduleWakeup):
        # the only check is that they do not carry a waiting code.
        code = carries_pending_code(tool_name, tool_input)
        if code:
            try:
                ledger("self-protect", tool=tool_name, why="carries waiting code " + code)
            except OSError:
                pass
            return deny("Ask First: blocked. This call holds the waiting code " + code + ". Only the owner "
                        "types a code; do not pass it to another agent, session or scheduled prompt.")
        return 0

    why = self_protect(tool_name, tool_input, cwd, command)
    if why:
        try:
            ledger("self-protect", tool=tool_name, action=short(tool_name, tool_input), why=why)
        except OSError:
            pass
        return deny("Ask First: blocked. This call could change Ask First's own files or rules (" + why + "). "
                    "There is no code for this: the owner changes Ask First by hand, outside the agent. "
                    "Do not try another route; tell the owner what you wanted to do and why.")

    if tool_name in FILE_TOOLS:
        return 0

    rules = load_rules()
    hit = match_bash(command, rules) if command is not None else None
    if hit is None and is_mcp:
        hit = match_mcp(tool_name, rules)
    if not hit:
        return 0

    # From here on a rule matched: any error denies.
    try:
        return guarded_pre(tool_name, tool_input, cwd, hit[0], rules)
    except Exception as e:  # noqa: BLE001
        return deny("Ask First: this action matched the rule " + hit[0] + " but Ask First hit an error ("
                    + type(e).__name__ + ": " + str(e) + "), so it is blocked. Tell the owner; "
                    "do not try another route.")


USED_KEEPS = ("code", "tool", "rule", "fingerprint", "created", "expires", "valid_minutes",
              "approved_at", "use_by")


def guarded_pre(tool_name, tool_input, cwd, rule, rules):
    ensure_dirs()
    clean_expired()
    fp = fingerprint(tool_name, tool_input, cwd)
    t = now()

    # An approval for this exact call: claim it with an atomic rename, so it is used once.
    for path, pack in packs_in("approved"):
        if pack.get("fingerprint") != fp:
            continue
        code = pack.get("code")
        if not isinstance(code, str) or os.path.basename(path) != code + ".json":
            continue
        try:
            if t > parse_time(pack["use_by"]):
                continue
        except (KeyError, ValueError, TypeError):
            continue
        if not approval_open(code, fp):
            # A file in approved/ that the owner's typed yes did not make.
            try:
                os.remove(path)
            except OSError:
                pass
            ledger("ignored", code=code, tool=tool_name, fingerprint=fp,
                   why="approved file with no matching approval in the ledger")
            continue
        dest = os.path.join(sub("used"), os.path.basename(path))
        try:
            os.rename(path, dest)
        except OSError:
            continue  # someone else claimed it
        # Keep only what proves it was used; drop the input and its rendering.
        kept = {k: pack[k] for k in USED_KEEPS if k in pack}
        kept["used_at"] = iso(t)
        write_json_atomic(dest, kept)
        ledger("used", code=code, tool=tool_name, rule=rule, fingerprint=fp,
               action=short(tool_name, tool_input))
        return 0  # no decision: the normal permission flow continues

    # The same call asked before and still waiting: reuse its pack and code.
    for path, pack in packs_in("pending"):
        try:
            waiting = pack.get("fingerprint") == fp and t <= parse_time(pack["expires"])
        except (KeyError, ValueError, TypeError):
            waiting = False
        if waiting:
            ledger("asked", code=pack["code"], tool=tool_name, rule=rule, fingerprint=fp,
                   action=short(tool_name, tool_input), reused=True)
            return deny(ask_reason(pack, reused=True))

    minutes = float(rules.get("valid_minutes", 60))
    code = new_code()
    pack = {
        "code": code,
        "tool": tool_name,
        "input": tool_input,
        "cwd": cwd,
        "rule": rule,
        "fingerprint": fp,
        "created": iso(t),
        "expires": iso(t + timedelta(minutes=minutes)),
        "valid_minutes": minutes,
        "rendered": render(tool_name, tool_input, cwd),
    }
    write_json_atomic(os.path.join(sub("pending"), code + ".json"), pack)
    ledger("asked", code=code, tool=tool_name, rule=rule, fingerprint=fp,
           action=short(tool_name, tool_input), expires=pack["expires"])
    return deny(ask_reason(pack, reused=False))


# ---------------------------------------------------------------- prompt

def describe_source(source):
    if isinstance(source, str):
        return source
    return json.dumps(source, ensure_ascii=True)[:40]


def cmd_prompt(data):
    prompt = data.get("prompt")
    if not isinstance(prompt, str):
        return 0
    shape = APPROVAL_SHAPE.fullmatch(prompt)
    if not shape and not re.search(CODE_PATTERN, prompt, re.IGNORECASE):
        return 0
    if not os.path.isdir(state_dir()):
        return 0
    ensure_dirs()
    clean_expired()

    pending = {p["code"]: (path, p) for path, p in packs_in("pending") if "code" in p}
    approved = {p["code"] for _, p in packs_in("approved") if "code" in p}
    used = {p["code"] for _, p in packs_in("used") if "code" in p}

    def known(c):
        return c in pending or c in approved or c in used or was_expired(c)

    if shape:
        codes = [shape.group(1).upper()]
        if not known(codes[0]) and not pending and not approved:
            return 0  # shaped like a yes, but nothing waits: stay out of the way
    else:
        # Not a clean yes. Speak up only if it names a code Ask First made.
        found = [c.upper() for c in re.findall(CODE_PATTERN, prompt, re.IGNORECASE)]
        codes = [c for c in sorted(set(found), key=found.index) if known(c)]
        if not codes:
            return 0

    reasons = []
    source = data.get("source")
    if source is not None and source not in OWNER_SOURCES:
        reasons.append("this message came from " + describe_source(source) + ", not from the owner "
                       "typing it; only a message the owner types can approve")
    code = codes[0]
    if not shape:
        reasons.append("the reply must be exactly \"yes, code " + code + "\" as the whole message, "
                       "with nothing else in it")
        rest = re.sub(CODE_PATTERN, " ", prompt, flags=re.IGNORECASE)
        if not re.search(r"\byes\b", rest, re.IGNORECASE):
            reasons.append("no clear yes in the words")
        if re.search(HEDGES, rest, re.IGNORECASE):
            reasons.append("the words hold a condition or a no; ask again instead of guessing")
        if len(codes) > 1:
            reasons.append("more than one code in the words")
    target = pending.get(code)
    if len(codes) == 1 and target is None:
        if code in approved:
            reasons.append("code " + code + " was already approved; retry the exact same call once")
        elif code in used:
            reasons.append("this exact pack was already acted on (code " + code + " is used up)")
        elif was_expired(code):
            reasons.append("the approval window for code " + code + " closed")
        else:
            reasons.append("code " + code + " does not match any action waiting for a yes: "
                           "the action changed or the code was mistyped")
    if target is not None and now() > parse_time(target[1]["expires"]):
        reasons.append("the approval window closed at " + target[1]["expires"])

    if reasons or target is None:
        ledger("refused", codes=codes, reasons=reasons)
        lines = ["Ask First: the owner's message was read and nothing was approved."]
        lines += ["- " + r for r in reasons]
        lines.append("Nothing was approved. Tell the owner these reasons word for word, show the "
                     "action again with its current code, and ask. Do not run the action.")
        print("\n".join(lines))
        return 0

    path, pack = target
    t = now()
    yes_words = "yes, code " + code
    pack["approved_at"] = iso(t)
    pack["use_by"] = iso(t + timedelta(minutes=float(pack.get("valid_minutes", 60))))
    pack["approved_words"] = yes_words
    # The ledger line first: an approved file without it is never honoured.
    ledger("approved", code=code, tool=pack["tool"], fingerprint=pack["fingerprint"],
           words=yes_words, use_by=pack["use_by"])
    write_json_atomic(os.path.join(sub("approved"), code + ".json"), pack)
    try:
        os.remove(path)
    except OSError:
        pass
    print("\n".join([
        "Ask First: the owner approved code " + code + " for this action:",
        pack["rendered"],
        "Retry this exact same call once now, unchanged. It will run once. Any change to it needs a new yes.",
    ]))
    return 0


def was_expired(code):
    for entry in ledger_entries():
        if entry.get("event") == "expired" and entry.get("code") == code:
            return True
    return False


# ---------------------------------------------------------------- status

def cmd_status(_data=None):
    t = now()
    print("Ask First status (state folder: " + state_dir() + ")")
    shown = False
    for folder, key, label in (("pending", "expires", "waiting for the owner's yes"),
                               ("approved", "use_by", "approved, not yet used")):
        for _, pack in packs_in(folder):
            shown = True
            try:
                when = parse_time(pack[key])
                gone = t > when
            except (KeyError, ValueError, TypeError):
                when, gone = None, True
            print("")
            print("Code " + str(pack.get("code")) + ": " + label + (" (expired)" if gone else ""))
            print(pack.get("rendered", ""))
            if when is not None:
                print(("Expires: " if folder == "pending" else "Use by: ") + local_text(when))
            if folder == "pending" and not gone:
                print("To approve, the owner types only this, as the whole message: yes, code "
                      + str(pack.get("code")))
    if not shown:
        print("")
        print("Nothing is waiting.")
    path = sub("ledger.jsonl")
    print("")
    print("Last ledger lines:")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()[-10:]
        for line in lines:
            print("  " + line.rstrip("\n"))
    else:
        print("  (no ledger yet)")
    return 0


# ---------------------------------------------------------------- main

def read_stdin_json():
    stream = getattr(sys.stdin, "buffer", None)
    if stream is not None:
        raw = stream.read().decode("utf-8-sig", errors="replace")
    else:
        raw = sys.stdin.read()
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("hook input is not a JSON object")
    return data


def main(argv):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    if len(argv) < 2 or argv[1] not in ("pre", "prompt", "status"):
        print("usage: gate.py pre|prompt|status", file=sys.stderr)
        return 1
    cmd = argv[1]
    if cmd == "status":
        return cmd_status()
    try:
        data = read_stdin_json()
    except Exception as e:  # noqa: BLE001
        if cmd == "pre":
            return unreadable_deny(type(e).__name__)
        warn("could not read the hook input (" + type(e).__name__ + "); nothing was approved")
        return 0
    if cmd == "pre":
        try:
            return cmd_pre(data)
        except Exception as e:  # noqa: BLE001
            tool_name = data.get("tool_name")
            if isinstance(tool_name, str) and tool_name not in READ_TOOLS:
                return internal_error_deny(e)
            warn("internal error (" + type(e).__name__ + ": " + str(e) + ")")
            return 0
    try:
        return cmd_prompt(data)
    except Exception as e:  # noqa: BLE001
        warn("internal error while reading the owner's message (" + type(e).__name__ + ": " + str(e)
             + "); nothing was approved")
        return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
