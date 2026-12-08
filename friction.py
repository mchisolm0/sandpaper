#!/usr/bin/env python3
"""Record agent tool failures and slow turns as redacted JSONL events that agents can annotate by event id."""

import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import signal
import sqlite3
import sys
import time
import uuid
from datetime import datetime, timezone

# shutil and subprocess are imported where probes use them. Hooks run on every tool call, and most calls record
# nothing, so they skip that load time.

SCHEMA = 1
INPUT_LIMIT = 2000
OUTPUT_LIMIT = 2000
PROBE_SECONDS = 2
VERSION_TTL_SECONDS = 600
SHELL_TOOLS = {"bash", "powershell", "exec_command", "shell", "shell_command"}
# Exit 1 from these means "no match" or "differs", so it is recorded as low signal.
EXPECTED_EXIT_1 = {"rg", "grep", "egrep", "fgrep", "diff", "cmp", "test", "["}
# A turn that succeeds slowly is friction too: flag it once it runs this long or repeats one command this often.
SLOW_TURN_MS = 15 * 60 * 1000
REPEAT_LIMIT = 8
# Note keys name a problem across reports, so they stay plain slugs that work as titles.
KEY_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]*")
# Commands agents run many times while exploring, editing, or scripting, so repeating them is not a signal.
EXPLORE_COMMANDS = {"rg", "grep", "egrep", "fgrep", "cat", "ls", "sed", "head", "tail", "find", "fd", "wc", "echo",
                    "printf", "pwd", "cd", "test", "[", "diff", "cmp", "jq", "awk", "sort", "uniq", "cut", "tr",
                    "file", "stat", "which", "command", "type", "tree", "true", "nl",
                    "mkdir", "cp", "mv", "rm", "touch", "ln", "chmod", "mktemp", "basename", "dirname", "realpath",
                    "tee", "date", "seq", "uname", "hostname",
                    "export", "unset", "local", "readonly", "break", "continue", "return", "shift", "set", "source",
                    ".", ":"}
EXPLORE_GIT = {"status", "log", "diff", "show", "branch", "rev-parse", "ls-files", "blame", "grep"}
# Interactive UI-driving actions step through screens many times in a normal verification pass.
EXPLORE_DEVICE_ACTIONS = {"press", "tap", "click", "swipe", "scroll", "type", "fill", "snapshot", "screenshot",
                          "wait", "open", "close", "back", "home", "keyboard", "orientation", "find", "get",
                          "sync", "logs", "gesture", "alert", "wake"}
EXPLORE_SIMCTL_ACTIONS = {"list", "io", "openurl", "ui", "status_bar", "get_app_container", "getenv"}
EXPLORE_SUBCOMMANDS = {
    "git": EXPLORE_GIT,
    "agent-device": EXPLORE_DEVICE_ACTIONS,
    "agent-device-mini": EXPLORE_DEVICE_ACTIONS,
    "agent-device-macbook": EXPLORE_DEVICE_ACTIONS,
}
DEVICE_WRAPPER_VARS = {"$AD", "${AD}", "$AGENT_DEVICE", "${AGENT_DEVICE}"}
INLINE_SCRIPT_FLAGS = {
    "python": {"-c", "-"},
    "python3": {"-c", "-"},
    "node": {"-e", "-p", "-pe", "-ep", "--eval", "--print", "-"},
}
INLINE_VALUE_FLAGS = {
    "python": {"-W", "-X", "--check-hash-based-pycs"},
    "python3": {"-W", "-X", "--check-hash-based-pycs"},
    "node": {"-r", "--require", "--import", "--loader", "--input-type", "--env-file", "-C", "--conditions"},
}
# Global options whose value is the next argument, so it is not mistaken for a subcommand.
VALUE_OPTIONS = {"-C", "-c", "-R", "--repo", "--filter", "-F", "--dir", "--prefix", "--cwd",
                 "--serial", "--udid", "--device", "--session", "--platform", "--out"}
# Options of env, sudo, timeout, and nice that take the next argument as their value.
WRAPPER_VALUE_OPTIONS = {"-u", "-g", "-C", "-D", "-s", "-k", "-n", "--user", "--group", "--unset", "--chdir",
                         "--signal", "--kill-after", "--adjustment"}
# Only these get a --version probe: rerunning an arbitrary failed command could have side effects.
VERSIONED_TOOLS = {"git", "gh", "rg", "grep", "jq", "make", "node", "bun", "deno", "pnpm", "npm", "npx", "yarn",
                   "python", "python3", "uv", "pip", "cargo", "rustc", "docker", "tsc", "mise", "curl"}
HARNESSES = {"claude": "claude-code", "codex": "codex", "opencode": "opencode"}
HARNESS_BINARIES = {"claude-code": "claude", "codex": "codex", "opencode": "opencode"}
# First line of both OpenCode plugin templates; install and uninstall only touch files that carry it.
OPENCODE_MARKER = "// Installed by sandpaper friction.py; install and uninstall manage this file."
# sha256 of the unmarked OpenCode plugin template from the first release, so upgrades can replace it.
LEGACY_OPENCODE_SHA256 = "8f1810c45d1e17bb4711be09a15fd59b3a5eb9641abdce74d7a0f9b85664b0fe"

REDACTED = "[REDACTED]"
# Redaction sees at most this much of one field, cut at a line boundary so no value loses its label.
REDACT_WINDOW = 262_144
# Output lines longer than this are omitted: harnesses truncate big outputs before hooks see them, which can
# cut a secret's label off its value, and such lines (minified code, blobs) are rarely diagnostic anyway.
MAX_OUTPUT_LINE = 4096
# Anchored to line starts so short lines are not rescanned from every offset.
LONG_LINE = re.compile(rf"(?m)^[^\n]{{{MAX_OUTPUT_LINE + 1},}}")
# Names that mark the next value as secret: API_KEY=..., --token ..., "password": ...
_NAME = (r"[\w.-]{0,80}?(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key"
         r"|credentials?|auth(?!ors?\b)|cookie|session[_-]?key|signature)[\w.-]{0,80}")
_HEADER = r"(?:proxy-)?authorization|x-[a-z-]*(?:key|token)|api-key|(?:set-)?cookie"
# Anchors name matching to word starts, which keeps long unbroken runs fast.
_START = r"(?<![\w.-])"
# A quoted string (escape aware, including \"...\" inside JSON text), a bracketed list, or a bare word.
# The lookahead skips values an earlier rule already replaced.
_VALUE = (r"(?!\[REDACTED)(?:\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'|\\\"[^\"\n]*?\\\"|\[[^\]\n]*\]"
          r"|[^\s\"'&;|,)}\]]+)")
_BLOB = r"A-Za-z0-9+_-"
# Each rule replaces its `s` group. Values from rules marked True are also redacted literally in related
# text, so a secret labeled in a command (API_KEY=x) is caught when the output echoes it unlabeled.
REDACTIONS = [(re.compile(pattern), harvest) for pattern, harvest in (
    (r"(?s)(?P<s>-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z))", False),
    # A key body whose BEGIN line fell before the redaction window.
    (r"(?s)\A(?P<s>(?:(?!-----BEGIN ).)*?-----END [A-Z ]*PRIVATE KEY-----)", False),
    (rf"(?i)\b(?:{_HEADER})\\?[\"']?\s*:\s*\\?[\"']?(?P<s>[^\"'\\\n]+)", True),
    (r"(?i)\b[a-z][a-z0-9+.-]*://(?P<s>[^/\s:@\"']+:[^/\s@\"']*)@", True),
    (r"(?i)\bbearer\s+(?P<s>[\w.~+/=-]{8,})", True),
    # Known token formats. The lookbehind allows a preceding underscore, as in mcp__x_ghp_....
    (r"(?<![A-Za-z0-9])(?P<s>(?:gh[pousr]_\w{20,}|github_pat_\w{20,}|sk-[\w-]{20,}|xox[abeoprs]-[\w-]{10,}"
     r"|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[\w-]{30,}|glpat-[\w-]{20,}|npm_\w{30,}|[sr]k_live_\w{16,}|hf_\w{30,}"
     r"|tskey-[\w-]{16,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}))", True),
    (rf"(?i){_START}{_NAME}\\?[\"']?\s*[:=]\s*(?P<s>{_VALUE})", True),
    (rf"(?i){_START}--?{_NAME}\s+(?P<s>{_VALUE})", True),
    # Every shell env assignment, secret-looking name or not: FOO=bar cmd, export foo=bar. Not harvested,
    # since values like NODE_ENV=test are common words.
    (rf"(?<![\w-])(?:export\s+\w+|[A-Z_][A-Z0-9_]*)=(?P<s>{_VALUE})", False),
    # Unknown token formats: long opaque runs mixing upper, lower, and digits. Hex hashes and UUIDs survive.
    (rf"(?<![{_BLOB}])(?=[{_BLOB}]*[A-Z])(?=[{_BLOB}]*[a-z])(?=[{_BLOB}]*[0-9])(?P<s>[{_BLOB}]{{32,}}={{0,2}})(?![{_BLOB}])",
     True),
)]


# More secrets than this in related fields means the field is omitted rather than partly redacted.
MAX_SECRETS = 64
# Longer values are not reused literally; they would make the replacement regex itself the bottleneck.
MAX_SECRET_LENGTH = 1024
# A secret-named key whose value is a JSON array or object: {"tokens": [...]} or "credentials": {...}.
_CONTAINER = re.compile(rf"(?i){_START}{_NAME}\\?[\"']?\s*[:=]\s*(?=[\[{{])")


def is_label(value):
    # Words that could also be secret labels (password, literal-token-value). See replace_known().
    return bool(re.fullmatch(r"[A-Za-z_.-]+", value) and re.fullmatch(_NAME, value, re.I))


def harvestable(value):
    # Long values, or short ones that are not plain words like true/none, are worth redacting everywhere.
    return (len(value) >= 8 or (len(value) >= 5 and not value.isalpha())) and len(value) <= MAX_SECRET_LENGTH


def harvest(value, found):
    if harvestable(value):
        # Keep both spellings: an escaped input value (pa\"ss) is often echoed decoded (pa"ss).
        found.update({value, re.sub(r"\\(.)", r"\1", value)})


def balanced_end(text, start):
    """Index just past the bracket that closes the one at text[start], ignoring brackets in strings."""
    depth, quoted, index = 0, False, start
    while index < len(text):
        char = text[index]
        if quoted:
            if char == "\\":
                index += 1
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return len(text)


def redact_containers(text, found):
    """Replace whole bracketed values after secret-named keys, across nesting and newlines."""
    parts, position = [], 0
    for match in _CONTAINER.finditer(text):
        if match.start() < position:
            continue
        end = balanced_end(text, match.end())
        # Values only: a harvested key name ("password") would erase that label elsewhere. Each match
        # consumes a whole quoted string, so a rejected key cannot shift matching onto its separator.
        for string in re.finditer(r'"((?:[^"\\\n]|\\.)*)"(\s*:)?', text[match.end():end]):
            if not string[2]:
                harvest(string[1], found)
        parts += [text[position:match.end()], REDACTED]
        position = end
    return "".join(parts) + text[position:]


def redact(text, found=None):
    """Redact secrets in text. found: optional set that collects secret values to reuse on related text.

    Callers that share found should check len(found) > MAX_SECRETS and omit the text, since known
    secrets are no longer replaced literally past that point.
    """
    found = set() if found is None else found
    # Literal values of secret-named env vars catch tokens echoed in output in any format.
    found.update(value for name, value in os.environ.items()
                 if 8 <= len(value) <= MAX_SECRET_LENGTH and not value.startswith("/")
                 and re.fullmatch(_NAME, name, re.I))

    def replace_known(text):
        if not found or len(found) > MAX_SECRETS:
            return text
        # One alternation pass per kind, longest first, rather than one full scan per secret.
        plain = sorted((value for value in found if not is_label(value)), key=len, reverse=True)
        labels = sorted((value for value in found if is_label(value)), key=len, reverse=True)
        if plain:
            text = re.compile("|".join(map(re.escape, plain))).sub(REDACTED, text)
        if labels:
            # A label-like secret (POSTGRES_PASSWORD=password) is replaced only where it is not acting as a
            # label (--password x, password=x, "password": x), so the rules can still find the value after it.
            alternatives = "|".join(map(re.escape, labels))
            text = re.sub(rf"(?<![\w-])(?:{alternatives})(?![\w-]|\\?[\"']?\s*[:=])", REDACTED, text)
        return text

    # Known secrets go first, whole, before label rules can split them (password=a,b;c); and again last
    # for anything harvested meanwhile. replace_known() leaves label positions alone, so neither pass erases labels.
    text = replace_known(redact_containers(text, found))
    for pattern, harvested in REDACTIONS:
        def replace(match):
            if harvested:
                harvest(match["s"].strip("\\\"'"), found)
            whole, start = match[0], match.start()
            return whole[:match.start("s") - start] + REDACTED + whole[match.end("s") - start:]
        text = pattern.sub(replace, text)
    # Known secrets (env, related fields, harvested above) may also appear unlabeled in this text.
    return replace_known(text)


def redact_value(value, found):
    """Redact a JSON-like tool input before it is serialized, so nesting and quoting cannot hide secrets."""
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            if isinstance(key, str) and re.fullmatch(f"{_NAME}|{_HEADER}", key, re.I):
                for leaf in leaves(item):
                    harvest(leaf, found)
                redacted[key] = REDACTED
            else:
                redacted[key] = redact_value(item, found)
        return redacted
    if isinstance(value, list):
        return [redact_value(item, found) for item in value]
    if isinstance(value, str):
        # Only the head of the serialized input survives truncation, so long leaves need not be scanned whole.
        return redact(window(value, INPUT_LIMIT * 8, tail=False), found)
    return value


def leaves(value):
    if isinstance(value, dict):
        return [leaf for item in value.values() for leaf in leaves(item)]
    if isinstance(value, list):
        return [leaf for item in value for leaf in leaves(item)]
    return [value] if isinstance(value, str) else []


def window(text, size, tail):
    """At most size chars from one end of text, cut at a line boundary; "" when one line is longer."""
    if len(text) <= size:
        return text
    part = text[-size:] if tail else text[:size]
    cut = part.find("\n") if tail else part.rfind("\n")
    if cut < 0:
        return ""
    return part[cut + 1:] if tail else part[:cut]


def clip(text, limit, tail=False, found=None):
    """Redact, then truncate to limit characters. tail keeps the end, where errors usually are."""
    if not isinstance(text, str) or not text.strip():
        return None
    visible = window(text, REDACT_WINDOW, tail)
    if not visible.strip():
        return f"[{len(text)} chars omitted: too long to redact safely]"
    found = set() if found is None else found
    # Redact before dropping long lines so secrets labeled on them still reach related text.
    text = redact(visible, found)
    if len(found) > MAX_SECRETS:
        return f"[{len(text)} chars omitted: more than {MAX_SECRETS} secrets to redact safely]"
    if tail:
        text = LONG_LINE.sub(lambda line: f"[{len(line[0])}-char line omitted]", text)
    if len(text) <= limit:
        return text
    marker = f"[{len(text) - limit} chars truncated]"
    return f"{marker}\n{text[-limit:]}" if tail else f"{text[:limit]}\n{marker}"


def clip_fields(fields, found=None):
    """clip() related (text, limit, tail) fields with one secret set, so a secret found in any is redacted in all."""
    found = set() if found is None else found
    for text, limit, tail in fields:
        clip(text, limit, tail, found)
    return [clip(text, limit, tail, found) for text, limit, tail in fields]


def scrub(value):
    return redact(value) if isinstance(value, str) else value


def object_value(value):
    return value if isinstance(value, dict) else {}


def event_key(source, event):
    ids = [event.get("session_id"), event.get("tool_use_id")]
    if not all(isinstance(value, str) and value for value in ids):
        raise ValueError("missing call identity")
    return hashlib.sha256(json.dumps([source, *ids]).encode()).hexdigest()


def now_ms():
    return int(time.time() * 1000)


def shell_wrapper(key, start="START"):
    # Two subshells isolate the observer trap from the command's traps and exits.
    # The marker carries the start time so the post hook can compute duration without extra state.
    prefix = f"(\ntrap 'printf \"\\n__FRICTION_EXIT_{key}_{start}:%s\\n\" \"$?\"' EXIT\n(\neval "
    return prefix, "\n)\n)"


def unwrap_codex_shell(key, command):
    """Return (original command, start ms) for a command wrapped by wrap_codex_shell, else None."""
    prefix, suffix = (re.escape(part) for part in shell_wrapper(key))
    match = re.fullmatch(prefix.replace("START", r"(\d+)") + r"(.*)" + suffix, command, re.S)
    if not match:
        return None
    try:
        original = shlex.split(match[2])
    except ValueError:
        original = []
    return (original[0] if len(original) == 1 else match[2]), int(match[1])


def wrap_codex_shell(event):
    if event.get("hook_event_name") != "PreToolUse" or event.get("tool_name") != "Bash":
        return None
    inputs = object_value(event.get("tool_input"))
    command = inputs.get("command")
    if not isinstance(command, str) or os.name != "posix":
        raise ValueError("shell wrapper requires a POSIX command")
    key = event_key("codex", event)
    if unwrap_codex_shell(key, command):
        return None
    prefix, suffix = shell_wrapper(key, now_ms())
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "allow",
        "updatedInput": {**inputs, "command": prefix + shlex.quote(command) + suffix},
    }}


def exit_status(response):
    # ponytail: recognize known result formats; add adapters as tools expose new ones.
    if isinstance(response, dict):
        code = response.get("exit_code", response.get("exitCode"))
        if type(code) is int:
            return code
        return exit_status(response.get("metadata"))
    if isinstance(response, str):
        match = re.search(r"^(?:Exit code|Process exited with code) (-?\d+)\b", response, re.M)
        if match:
            return int(match[1])
    return None


def response_text(response):
    """The human-readable part of a tool result, for the output tail."""
    if isinstance(response, str):
        return re.sub(r"\AExit code -?\d+\n?", "", response)
    result = object_value(response)
    parts = [result[name] for name in ("output", "stdout", "stderr", "error") if isinstance(result.get(name), str)]
    if parts:
        # Empty output stays empty: low-signal detection treats "printed nothing" as meaningful.
        return "\n".join(part for part in parts if part)
    return json.dumps(response, ensure_ascii=False) if response else None


class _KeepCommentNewline(io.StringIO):
    """Consume `#` comment text in shlex.readline() while leaving the trailing newline for the lexer."""

    def readline(self, size=-1):
        line = super().readline(size)
        if line.endswith("\n"):
            self.seek(self.tell() - 1)
            return line[:-1]
        return line


def shell_tokens(command):
    try:
        # Newlines separate commands like `;`, so they are punctuation, after joining `\` line continuations.
        lexer = shlex.shlex(_KeepCommentNewline(command.replace("\\\n", " ")), posix=True,
                            punctuation_chars="();<>|&\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return None


def simple_commands(command):
    """argv of each simple command in a shell string, without leading assignments or wrappers; None if it does
    not parse."""
    tokens = shell_tokens(command)
    if tokens is None:
        return None
    commands, current, wrapped, skip = [], None, False, False
    heredoc, skip_delim = False, False
    for token in tokens:
        # A heredoc body starts after the newline; keep parsing any arguments on the command line itself.
        if heredoc and "\n" in token:
            break
        if skip_delim:
            if token == "-":
                continue
            skip_delim = False
            continue
        if token == "<<":
            if current is not None:
                current.append("<<")
            heredoc, skip_delim = True, True
            continue
        if re.fullmatch(r"[|&;\n]+", token):
            current, wrapped, skip = None, False, False
        elif current is not None:
            current.append(token)
        elif skip:
            skip = False
        elif re.fullmatch(r"time|env|sudo|timeout|nohup|nice", token):
            wrapped = True
        # Loop and case headers (`for f in a b`) run nothing, so they are consumed but not recorded.
        elif token in {"for", "case", "select"}:
            current = []
        # Wrapper options, their values, and durations, e.g. `env -i`, `sudo -u root`, `timeout 300`.
        elif wrapped and re.fullmatch(r"-.*|\d+(?:\.\d+)?[smhd]?", token, re.S):
            skip = token in WRAPPER_VALUE_OPTIONS
        elif not re.fullmatch(r"\w+=.*|[({!}]|if|then|else|elif|fi|while|until|do|done|esac", token, re.S):
            current = [token]
            commands.append(current)
    return commands


def command_names(command):
    """argv[0] basenames of each simple command in a shell string, in order; None if it does not parse."""
    commands = simple_commands(command)
    return None if commands is None else [Path(argv[0]).name for argv in commands]


def is_inline_script(name, argv):
    """True for one-off inline python/node snippets (`-c`, `-e`, `-p`, or stdin `-`), checked before script/module args."""
    flags = INLINE_SCRIPT_FLAGS.get(name)
    if not flags:
        return False
    value_flags = INLINE_VALUE_FLAGS.get(name, ())
    is_python = name in {"python", "python3"}
    skip_next = False
    after_double_dash = False
    has_heredoc = False
    args = argv[1:]
    for idx, arg in enumerate(args):
        if arg == "<<":
            has_heredoc = True
            continue
        if skip_next:
            skip_next = False
            continue
        if re.fullmatch(r"&?[<>]+&?", arg):
            skip_next = True
            continue
        if arg.isdigit() and idx + 1 < len(args) and re.fullmatch(r"&?[<>]+&?", args[idx + 1]):
            continue
        if after_double_dash:
            return arg == "-"
        if arg == "--":
            after_double_dash = True
            continue
        if arg in flags or any(arg.startswith(f"{flag}=") for flag in flags if flag.startswith("--")):
            return True
        if arg in value_flags:
            skip_next = True
            continue
        if is_python and arg.startswith("-") and not arg.startswith("--") and len(arg) > 1:
            # Python allows bundled short options like `-Ic 'print(1)'`, `-Imunittest`, or `-Wignore`.
            for index, letter in enumerate(arg[1:]):
                if letter == "c":
                    return True
                if letter == "m":
                    return False
                if letter in {"W", "X"}:
                    if index == len(arg) - 2:
                        skip_next = True
                    break
            continue
        if not arg.startswith("-"):
            return False
    return has_heredoc


def command_kinds(command):
    """Program plus subcommand (`pnpm test`, `gh run`) of each non-exploration command in a shell string."""
    kinds = set()
    for argv in simple_commands(command) or []:
        raw = argv[0]
        if raw in EXPLORE_COMMANDS:
            continue
        name = Path(raw).name
        if not name or name in EXPLORE_COMMANDS:
            continue
        # The subcommand is the first positional argument, past options like `git -C repo` or `pnpm --filter web`.
        positional = [arg for previous, arg in zip(argv, argv[1:])
                      if arg != "<<" and not arg.startswith("-") and previous not in VALUE_OPTIONS]
        sub = positional[0] if positional and re.fullmatch(r"[a-z][\w:-]*", positional[0]) else None
        if sub and sub in EXPLORE_SUBCOMMANDS.get(name, ()):
            continue
        if name == "xcrun" and sub == "simctl":
            simctl_sub = positional[1] if len(positional) > 1 and re.fullmatch(r"[a-z][\w:-]*", positional[1]) else None
            if simctl_sub in EXPLORE_SIMCTL_ACTIONS:
                continue
        if raw in DEVICE_WRAPPER_VARS and sub in EXPLORE_DEVICE_ACTIONS:
            continue
        if is_inline_script(name, argv):
            continue
        kinds.add(f"{name} {sub}" if sub else name)
    return kinds


def low_signal(command, code, output):
    # Exit 1 from a trailing search or comparison. A plain single command is trusted outright. Compound
    # commands and redirections count only when nothing was printed, since an earlier step or a missing
    # input file (grep x < /missing) also exits 1 with an error. Negation never counts: `! grep` exiting
    # 1 means the match was found, so an assertion failed.
    if code != 1 or not isinstance(command, str) or "\n" in command:
        return False
    tokens, names = shell_tokens(command), command_names(command)
    if not names or names[-1] not in EXPECTED_EXIT_1 or "!" in tokens:
        return False
    plain = len(names) == 1 and not any(token.startswith(("<", ">")) for token in tokens)
    return plain or not (output or "").strip()


def categorize(shell, code, message):
    if shell and code is not None and code != 0:
        return f"exit-{code}"
    if isinstance(message, str):
        for pattern, name in (
            (r"timed out|timeout", "timeout"),
            (r"permission denied|not permitted", "permission-denied"),
            (r"unauthorized|authentication|invalid api key", "authentication"),
            (r"rate limit|too many requests", "rate-limit"),
            (r"no such file|file not found|does not exist", "missing-file"),
            (r"verification failed|failed to find expected", "patch-mismatch"),
        ):
            if re.search(pattern, message, re.I):
                return name
    return "tool-error"


def track_turn(source, event):
    """Count a tool call toward its turn. Returns a reminder the first time the turn runs past SLOW_TURN_MS or a
    command kind reaches REPEAT_LIMIT, so slow work that never fails still gets recorded.

    A turn starts at UserPromptSubmit (Claude Code), when turn_id changes (Codex, OpenCode), or at the first call
    seen for a session.
    """
    session, name = event.get("session_id"), event.get("hook_event_name")
    prompt = name == "UserPromptSubmit"
    if not isinstance(session, str) or not session or event.get("is_interrupt") is True:
        return None
    if not prompt and name not in {"PostToolUse", "PostToolUseFailure"}:
        return None
    now = now_ms()
    call = None if prompt else tool_call(source, event)
    if not prompt and call is None:
        return None
    kinds = command_kinds(call["command"]) if call and isinstance(call["command"], str) else set()
    state = output_dir()
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    with sqlite3.connect(state / "friction-hooks.sqlite3", timeout=2) as db:
        db.execute("CREATE TABLE IF NOT EXISTS turns "
                   "(session TEXT PRIMARY KEY, turn TEXT, started INTEGER, state TEXT)")
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT turn, started, state FROM turns WHERE session = ?", (session,)).fetchone()
        turn_id = event.get("turn_id") if isinstance(event.get("turn_id"), str) else None
        if row is None or prompt or (turn_id and turn_id != row[0]):
            # Without a prompt hook the turn is first seen when a call ends, so it began at least when that call did.
            started = event.get("turn_started_ms")
            if type(started) is not int:
                started = now - ((call and call["duration_ms"]) or 0)
            row = (turn_id or uuid.uuid4().hex, started, '{"calls": 0, "repeats": {}}')
        turn, started, saved = row
        saved = json.loads(saved)
        tripped = []
        if not prompt:
            saved["calls"] += 1
            for kind in kinds:
                saved["repeats"][kind] = saved["repeats"].get(kind, 0) + 1
                if saved["repeats"][kind] == REPEAT_LIMIT:
                    tripped.append(("repeated-command", kind))
            if now - started >= SLOW_TURN_MS and not saved.get("slow"):
                saved["slow"] = True
                tripped.append(("slow-turn", None))
        db.execute("INSERT OR REPLACE INTO turns VALUES (?, ?, ?, ?)", (session, turn, started, json.dumps(saved)))
    reminders = []
    for category, kind in tripped:
        key = hashlib.sha256(json.dumps([source, session, turn, category, kind]).encode()).hexdigest()
        captured = capture(source, {**call, "key": key, "category": category, "signal": "high"})
        captured["turn"] = {
            "id": turn, "duration_ms": now - started, "calls": saved["calls"],
            "repeats": {scrub(other): count for other, count in saved["repeats"].items() if count > 1},
        }
        if not write([captured], key=key):
            continue
        if kind:
            what = f"`{scrub(kind)}` has run {REPEAT_LIMIT} times this turn"
            why = "an instruction, tool, or the environment has you retrying or polling"
        else:
            what = f"this turn has run {(now - started) // 60_000} minutes"
            why = "an instruction, tool, or the environment slowed you down"
        reminders.append(
            f"Friction event {captured['id']}: {what}, recorded with the latest command and environment. "
            + ask(captured["id"], why)
        )
    return "\n".join(reminders) or None


def observe(source, event):
    """Normalize a hook payload into failure fields for capture(), or None when the call succeeded."""
    if not isinstance(event, dict):
        raise ValueError("expected object")
    expected_event = "PostToolUseFailure" if source == "claude" else "PostToolUse"
    if event.get("hook_event_name") != expected_event or event.get("is_interrupt") is True:
        return None
    call = tool_call(source, event)
    return call if call and call["failed"] else None


def tool_call(source, event):
    """Normalize a PostToolUse or PostToolUseFailure payload into capture() fields plus `failed`. Returns None for
    this script's own commands, so a failed manual report never creates another report."""
    tool = event.get("tool_name")
    if not isinstance(tool, str) or not tool:
        raise ValueError("missing tool name")
    key = event_key(source, event)
    inputs = object_value(event.get("tool_input"))
    command = inputs.get("command", inputs.get("cmd"))
    duration = event.get("duration_ms")
    claude_failure = event.get("hook_event_name") == "PostToolUseFailure"
    response = event.get("error") if claude_failure else event.get("tool_response")
    marker_code = None
    if source == "codex" and tool == "Bash" and isinstance(command, str):
        unwrapped = unwrap_codex_shell(key, command)
        if unwrapped:
            command, started = unwrapped
            duration = duration if type(duration) is int else now_ms() - started
        if isinstance(response, str):
            marker = re.search(r"\n__FRICTION_EXIT_" + key + r"_\d+:([0-9]{1,3})\s*\Z", response)
            if marker:
                marker_code = int(marker[1])
                response = response[:marker.start()]
    if isinstance(command, str) and re.search(r"\bfriction\.py\b", command):
        return None
    if isinstance(response, str):
        try:
            response = json.loads(response)
        except ValueError:
            pass
    result = object_value(response)
    code = exit_status(response)
    if code is None:
        code = marker_code
    shell = tool.lower() in SHELL_TOOLS
    failed = claude_failure or result.get("isError") is True or result.get("success") is False
    failed = failed or bool(result.get("error")) or result.get("status") in {"error", "failed"}
    if shell and code is not None:
        failed = failed or code != 0
    if isinstance(response, str) and code is None:
        failed = failed or bool(re.match(r"(?:Error:|error:|apply_patch verification failed:)", response))
    output = response_text(response)
    if not shell:
        command = inputs or None
    elif not isinstance(command, str):
        command = None
    return {
        "failed": failed, "key": key, "tool": tool, "command": command, "exit_code": code,
        "duration_ms": duration if type(duration) is int else None, "output": output,
        "category": categorize(shell, code, response if isinstance(response, str) else result.get("error")),
        "signal": "low" if shell and low_signal(command, code, output) else "high",
        "cwd": event.get("cwd"), "session_id": event.get("session_id"), "turn_id": event.get("turn_id"),
        "model": event.get("model"), "agent": event.get("agent_type", event.get("agent")),
        "permission_mode": event.get("permission_mode"), "transcript_path": event.get("transcript_path"),
        "harness_version": event.get("harness_version"),
    }


def run_probes(commands, cwd):
    """Run metadata commands in parallel under one deadline. Failed or missing commands are omitted."""
    import subprocess

    env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0"}
    running, results = {}, {}
    for name, args in commands.items():
        try:
            running[name] = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                             text=True, start_new_session=True)
        except OSError:
            pass
    deadline = time.monotonic() + PROBE_SECONDS
    for name, process in running.items():
        try:
            stdout, _ = process.communicate(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            continue
        if process.returncode == 0 and stdout.strip():
            results[name] = stdout.strip()
    return results


def version_of(text):
    line = text.splitlines()[0] if text else ""
    match = re.search(r"\d+(?:\.\d+)+[\w.+-]*", line)
    return match[0] if match else line[:80] or None


def transcript_model(path):
    # Claude Code hook payloads omit the model; the transcript's latest assistant message has it.
    try:
        with open(path, "rb") as handle:
            handle.seek(max(0, os.fstat(handle.fileno()).st_size - 262144))
            tail = handle.read().decode("utf-8", "replace")
    except (OSError, TypeError):
        return None
    models = [model for model in re.findall(r'"model":"([^"]+)"', tail) if not model.startswith("<")]
    return models[-1] if models else None


def harness_name(source):
    if source in HARNESSES:
        return HARNESSES[source]
    # Manual reports infer the harness from its environment. Nested harnesses are best effort.
    if os.environ.get("CODEX_THREAD_ID"):
        return "codex"
    if os.environ.get("OPENCODE"):
        return "opencode"
    agent = re.match(r"[a-z-]+", os.environ.get("AI_AGENT", ""))
    return agent[0] if agent else "claude-code" if os.environ.get("CLAUDECODE") else None


def harness_version(name):
    # Prefer versions the harness exports; AI_AGENT can be inherited from an outer harness, so check its name.
    agent = re.fullmatch(r"([a-z-]+)_(\d+(?:-\d+)*)_\w+", os.environ.get("AI_AGENT", ""))
    if agent and agent[1] == name:
        return agent[2].replace("-", ".")
    return os.environ.get("CODEX_VERSION") if name == "codex" else None


def version_keys(names, cwd):
    """Cache keys for each binary found on PATH. They include cwd because version managers like mise
    resolve per directory behind one shim, and the binary mtime so upgrades miss the cache."""
    import shutil

    keys = {}
    for name in names:
        path = shutil.which(name)
        if path:
            keys[name] = f"{cwd}\0{path}\0{os.stat(path).st_mtime_ns}"
    return keys


def save_versions(cache, path):
    # Best effort: a lost cache write only costs a re-probe next time.
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        temporary.write_text(json.dumps(cache))
        os.replace(temporary, path)
    except OSError:
        pass


def repo_name(remote, toplevel):
    match = re.search(r"([^/:]+/[^/]+?)(?:\.git)?/?\Z", remote or "")
    return match[1] if match else Path(toplevel).name


def capture(source, failure):
    """Build one schema-v1 event. Hook observations and manual reports both go through here."""
    cwd = failure.get("cwd") or os.getcwd()
    command = failure.get("command")
    shell = isinstance(command, str)
    harness = harness_name(source)
    version = failure.get("harness_version") or harness_version(harness)
    probes = {
        "repo": ["git", "rev-parse", "--show-toplevel", "HEAD", "--abbrev-ref", "HEAD"],
        "remote": ["git", "config", "--get", "remote.origin.url"],
        "tailscale": ["tailscale", "status", "--self", "--json"],
    }
    tools = []
    # Low-signal events stay cheap; version probes can cost a few hundred milliseconds, so they are cached.
    if failure["signal"] == "high":
        names = (command_names(command) or []) if shell else []
        tools = list(dict.fromkeys(name for name in names if name in VERSIONED_TOOLS))[:3]
    binaries = tools + ([HARNESS_BINARIES[harness]] if harness in HARNESS_BINARIES and not version else [])
    keys = version_keys(binaries, cwd)
    cache_path = output_dir() / "versions.json"
    try:
        cache = json.loads(cache_path.read_text())
    except (OSError, ValueError):
        cache = {}
    now = time.time()
    cache = {key: entry for key, entry in cache.items() if isinstance(entry, list) and len(entry) == 2
             and isinstance(entry[0], (int, float)) and now - entry[0] < VERSION_TTL_SECONDS} \
        if isinstance(cache, dict) else {}
    versions = {name: cache[key][1] for name, key in keys.items() if key in cache}
    probes.update({f"version:{name}": [name, "--version"] for name in keys if name not in versions})
    results = run_probes(probes, cwd if os.path.isdir(cwd) else None)
    fresh = {name: version_of(results.get(f"version:{name}")) for name in keys if name not in versions}
    if fresh:
        save_versions({**cache, **{keys[name]: [now, found] for name, found in fresh.items()}}, cache_path)
        versions.update(fresh)
    repo = results.get("repo", "").splitlines()
    try:
        host = json.loads(results.get("tailscale", "")).get("Self", {}).get("DNSName", "").split(".")[0]
    except (ValueError, AttributeError):
        host = ""
    session = failure.get("session_id") or os.environ.get("CLAUDE_CODE_SESSION_ID") or os.environ.get("CODEX_THREAD_ID")
    launcher = "t3-code" if any(name.startswith("T3CODE_") for name in os.environ) else os.environ.get("TERM_PROGRAM")
    tool = None
    if failure.get("tool"):
        secrets = set()
        if not shell and command:
            command = json.dumps(redact_value(command, secrets), ensure_ascii=False, sort_keys=True)
        tool_input, output_tail = clip_fields(
            [(command, INPUT_LIMIT, False), (failure.get("output"), OUTPUT_LIMIT, True)], secrets)
        tool = {
            "name": scrub(failure["tool"]),
            "input": tool_input,
            "exit_code": failure.get("exit_code"),
            "duration_ms": failure.get("duration_ms"),
            "output_tail": output_tail,
            "versions": {name: versions.get(name) for name in tools},
        }
    return {
        "schema": SCHEMA,
        "kind": "event",
        "id": failure["key"][:16],
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "source": "manual" if source == "manual" else "hook",
        "signal": failure["signal"],
        "category": failure["category"],
        "harness": {
            "name": harness,
            "version": version or versions.get(HARNESS_BINARIES.get(harness)),
            "launcher": launcher,
            "session_id": session,
            "turn_id": failure.get("turn_id"),
            "model": scrub(failure.get("model") or transcript_model(failure.get("transcript_path"))),
            "agent": scrub(failure.get("agent")),
            "permission_mode": failure.get("permission_mode"),
        },
        "tool": tool,
        "context": {
            "cwd": clip(cwd, INPUT_LIMIT),
            "repo": scrub(repo_name(results.get("remote"), repo[0])) if len(repo) == 3 else None,
            "branch": scrub(repo[2]) if len(repo) == 3 else None,
            "commit": repo[1] if len(repo) == 3 else None,
        },
        "host": {
            "name": host or os.uname().nodename.split(".")[0],
            "via": "tailscale" if host else "hostname",
            "os": sys.platform,
            "arch": os.uname().machine,
        },
    }


def note(event_id, expected, actual, noticed, key=None):
    if not expected.strip() or not actual.strip():
        raise ValueError("expected and actual must be nonempty")
    if key is not None and not KEY_PATTERN.fullmatch(key):
        raise ValueError("key must be a lowercase slug, like gh-auth-expired")
    expected, actual, noticed = clip_fields([(text, INPUT_LIMIT, False) for text in (expected, actual, noticed)])
    return {
        "schema": SCHEMA, "kind": "note", "event": event_id,
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "expected": expected, "actual": actual, "noticed": noticed,
        **({"key": key} if key else {}),
    }


def output_dir():
    return Path(os.environ.get("FRICTION_DIR", Path.home() / ".local/state/friction")).expanduser()


def write(records, key=None, event_id=None):
    """Append JSONL records under the SQLite lock.

    key: new event key to deduplicate on; returns False when it was already recorded.
    event_id: existing event a note must attach to; raises ValueError when it is unknown.
    """
    state = output_dir()
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    # ponytail: a crash after append can duplicate; use a transactional report store if needed.
    # A short timeout: under contention, dropping one record beats stalling the tool call.
    with sqlite3.connect(state / "friction-hooks.sqlite3", timeout=2) as db:
        db.execute("CREATE TABLE IF NOT EXISTS reported (id TEXT PRIMARY KEY)")
        db.execute("BEGIN IMMEDIATE")
        if key and db.execute("SELECT 1 FROM reported WHERE id = ?", (key,)).fetchone():
            return False
        if event_id and not db.execute("SELECT 1 FROM reported WHERE substr(id, 1, 16) = ?", (event_id,)).fetchone():
            raise ValueError(f"unknown event {event_id}")
        with (state / "events.jsonl").open("a", encoding="utf-8") as handle:
            handle.write("".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records))
        if key:
            db.execute("INSERT INTO reported VALUES (?)", (key,))
    return True


def script_command():
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(Path(__file__).resolve()))}"


def ask(event_id, cause):
    """The reminder's request: report the event, or decline it with a reason so a repeat still surfaces."""
    return (
        f"If {cause}, attach a note: {script_command()} report --event {event_id} --expected TEXT --actual TEXT "
        f"--noticed TEXT --key SLUG. Otherwise decline it: {script_command()} decline --event {event_id} "
        "--key SLUG --reason TEXT. Your own slip (a guessed path, a typo, a bug in a throwaway script) is a decline. "
        "SLUG names the problem and is reused when it recurs; repeated declines of one SLUG surface for triage. "
        "Skip both only when nothing went wrong. Do not paste secrets. Continue the task."
    )


def record(source, event):
    failure = observe(source, event)
    if failure is None:
        return None
    captured = capture(source, failure)
    if not write([captured], key=failure["key"]) or failure["signal"] == "low":
        return None
    return (
        f"Friction event {captured['id']}: {source} {captured['tool']['name']} {failure['category']}, recorded with "
        "the command, output tail, and environment. "
        + ask(captured["id"], "an instruction, tool, or the environment caused this failure")
    )


def decline(event_id, key, reason):
    """Record that an agent judged an event not worth reporting, and why.

    The key groups declines, so a consumer such as an issue sync can surface a
    problem once agents keep declining it.
    """
    if not reason or not reason.strip():
        raise ValueError("reason must be nonempty")
    if not key or not KEY_PATTERN.fullmatch(key):
        raise ValueError("key must be a lowercase slug, like gh-auth-expired")
    [reason] = clip_fields([(reason, INPUT_LIMIT, False)])
    write([{
        "schema": SCHEMA, "kind": "decline", "event": event_id,
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "key": key, "reason": reason,
    }], event_id=event_id)


def report(expected, actual, noticed=None, event_id=None, key=None):
    """Attach a note to an existing event, or capture a new manual event with the note.

    key: optional slug naming the problem, reused each time it recurs, so a
    consumer such as an issue sync can group notes about the same problem.
    """
    if event_id:
        write([note(event_id, expected, actual, noticed, key)], event_id=event_id)
        return event_id
    dedupe = uuid.uuid4().hex
    captured = capture("manual", {"key": dedupe, "category": "manual", "signal": "high"})
    write([captured, note(captured["id"], expected, actual, noticed, key)], key=dedupe)
    return captured["id"]


def hook_script():
    return Path(__file__).resolve().with_name("friction_hook.py")


def hook_command(agent):
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(hook_script()))} {agent}"


def registered_hook(command, adapter):
    """True when command runs this checkout's hook, or the friction.py earlier versions registered, under any Python.
    Install may run under a different interpreter than the one that registered the hook (e.g. mise vs system)."""
    if not isinstance(command, str):
        return False
    try:
        argv = shlex.split(command)
    except ValueError:
        return False
    return argv[-2:] in ([str(hook_script()), adapter], [str(Path(__file__).resolve()), adapter])


# Codex's /hooks list titles each hook with its statusMessage; Claude Code shows it while the hook runs.
STATUS_MESSAGE = "sandpaper: record friction"


def hook_specs(agent):
    if agent == "claude":
        return [("PostToolUseFailure", None, "claude"), ("PostToolUse", None, "claude"),
                ("UserPromptSubmit", None, "claude")]
    return [("PostToolUse", None, "codex"), ("PreToolUse", "^Bash$", "codex-shell")]


def config_path(agent):
    home = Path.home()
    return home / (".claude/settings.json" if agent == "claude" else ".codex/hooks.json")


def edit_hooks(agent, action):
    path = config_path(agent)
    data = json.loads(path.read_text()) if path.exists() else {}
    hooks = data.setdefault("hooks", {})
    changed = False
    present = []
    for event, matcher, adapter in hook_specs(agent):
        command = hook_command(adapter)
        entries = hooks.setdefault(event, [])
        commands = {hook.get("command") for entry in entries for hook in entry.get("hooks", [])}
        found = command in commands
        present.append(found)
        # Install keeps only the current command; uninstall removes every copy.
        stale = {other for other in commands
                 if registered_hook(other, adapter) and (action == "uninstall" or other != command)}
        if action != "check" and stale:
            for entry in entries:
                entry["hooks"] = [hook for hook in entry.get("hooks", []) if hook.get("command") not in stale]
            entries[:] = [entry for entry in entries if entry.get("hooks")]
            changed = True
        if action == "install" and found:
            for hook in (hook for entry in entries for hook in entry.get("hooks", [])):
                if hook.get("command") == command and hook.get("statusMessage") != STATUS_MESSAGE:
                    hook["statusMessage"] = STATUS_MESSAGE
                    changed = True
        if action == "install" and not found:
            entry = {"hooks": [{"type": "command", "command": command, "timeout": 40,
                                "statusMessage": STATUS_MESSAGE}]}
            if matcher:
                entry["matcher"] = matcher
            entries.append(entry)
            changed = True
    if changed:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2) + "\n")
    return all(present)


def edit_opencode(action):
    target = Path.home() / ".config/opencode/plugins/friction.ts"
    # Earlier releases ran friction.py directly, so legacy detection below matches that path.
    script = json.dumps(str(Path(__file__).resolve()))
    # OpenCode 2 only loads plugins with a default {id, setup} export; 1.x expects named hook factories.
    version = run_probes({"opencode": ["opencode", "--version"]}, None).get("opencode", "")
    major = re.search(r"(\d+)\.\d+", version)
    template = "opencode-friction.ts" if major and int(major[1]) < 2 else "opencode-friction-v2.ts"
    content = Path(__file__).with_name(template).read_text().replace(
        "__FRICTION_SCRIPT__", json.dumps(str(hook_script())))
    existing = target.read_text() if target.exists() else None
    installed = existing == content
    # Ours: carries the install marker, or is the unmarked template the first release installed.
    legacy = existing is not None and hashlib.sha256(
        existing.replace(script, "__FRICTION_SCRIPT__").encode()).hexdigest() == LEGACY_OPENCODE_SHA256
    ours = existing is not None and (OPENCODE_MARKER in existing or legacy)
    if action == "install" and not installed:
        if (existing is not None and not ours) or (existing is None and target.is_symlink()):
            raise ValueError(f"existing plugin differs: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    elif action == "uninstall" and ours:
        target.unlink()
        return True
    return installed


def command_line():
    # Imported here so hooks, which run on every tool call, skip its load time.
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["report", "decline", "install", "check", "uninstall"])
    parser.add_argument("agent", nargs="?", choices=["claude", "codex", "opencode", "all"])
    parser.add_argument("--event", help="event id from a friction reminder; omit to capture a new event")
    parser.add_argument("--expected")
    parser.add_argument("--actual")
    parser.add_argument("--noticed")
    parser.add_argument("--key", help="lowercase slug naming the problem, reused each time it recurs")
    parser.add_argument("--reason", help="why a declined event is not worth reporting")
    args = parser.parse_args(sys.argv[1:])
    if args.action == "decline":
        if not args.event:
            parser.error("decline requires --event")
        os.umask(0o077)
        decline(args.event, args.key, args.reason)
        print(f"Friction event {args.event} declined: {output_dir() / 'events.jsonl'}")
        return
    if args.action == "report":
        os.umask(0o077)
        event_id = report(args.expected or "", args.actual or "", args.noticed, args.event, args.key)
        print(f"Friction note recorded for event {event_id}: {output_dir() / 'events.jsonl'}")
        return
    if not args.agent:
        parser.error("agent required")
    agents = ["claude", "codex", "opencode"] if args.agent == "all" else [args.agent]
    failed = False
    for agent in agents:
        installed = edit_opencode(args.action) if agent == "opencode" else edit_hooks(agent, args.action)
        status = "registered" if args.action == "install" or installed else "missing"
        if args.action == "uninstall":
            status = "removed" if installed else "absent"
        print(f"{agent}: {status}")
        failed |= args.action == "check" and not installed
    if failed:
        sys.exit(1)


def main():
    if len(sys.argv) > 1 and sys.argv[1] in {"report", "decline", "install", "check", "uninstall"}:
        return command_line()
    source = sys.argv[1] if len(sys.argv) == 2 else ""
    if source not in {"claude", "codex", "codex-shell", "opencode"}:
        raise ValueError("unknown adapter")
    os.umask(0o077)
    event = json.load(sys.stdin)
    if not isinstance(event, dict):
        raise ValueError("expected object")
    if source == "codex-shell":
        output = wrap_codex_shell(event)
        if output:
            print(json.dumps(output))
        return
    reminder = "\n".join(text for text in (record(source, event), track_turn(source, event)) if text)
    if reminder:
        if source == "opencode":
            print(json.dumps(reminder))
        else:
            print(json.dumps({"hookSpecificOutput": {
                "hookEventName": event["hook_event_name"], "additionalContext": reminder,
            }}))


def run():
    """Script entry point for both friction.py and friction_hook.py."""
    try:
        main()
    except ValueError as error:
        if len(sys.argv) > 1 and sys.argv[1] in {"report", "decline"}:
            # Manual report errors are argument problems the caller can fix, e.g. an unknown event id.
            print(f"friction: {error}", file=sys.stderr)
            sys.exit(2)
        print("FRICTION: automatic recording failed. Run friction.py report manually.", file=sys.stderr)
        sys.exit(1)
    except Exception:
        # Fail open: never block the tool call, and never print payloads or exceptions that may hold credentials.
        if len(sys.argv) > 1 and sys.argv[1] == "decline":
            print("FRICTION: decline failed. Retry friction.py decline with the same arguments.", file=sys.stderr)
        else:
            print("FRICTION: automatic recording failed. Run friction.py report manually.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    run()
