# Friction logger proof of concept

A local failure log for Claude Code, Codex, and OpenCode. Hooks record each
failed tool call, and each turn that runs long or keeps repeating a command, as
a redacted JSONL event with enough context to diagnose it, then ask the agent
to attach a short note to that same event, or decline it with a reason.

Requires Python 3.9+. Live sessions on Linux were checked with Claude Code
2.1.285, Codex CLI 0.159.0, and OpenCode 2.0.23. OpenCode has two plugins:
`opencode-friction-v2.ts` for 2.x and `opencode-friction.ts` for 1.x (built
against 1.18.32, not rechecked). The installer picks one from
`opencode --version` and swaps it after an upgrade, so rerun `install` when
OpenCode changes major version. The 2.x plugin uses hooks OpenCode passes at
runtime but does not yet publish types for, so it may need updates as that API
settles. macOS is untested.

```sh
python3 friction.py install all
python3 friction.py check all
# Attach a note to an event from a hook reminder
python3 friction.py report --event ID --expected 'What should have happened' --actual 'What happened' --noticed 'Likely cause' --key short-problem-slug
# Or decline it, with a reason, when it was your own slip
python3 friction.py decline --event ID --key short-problem-slug --reason 'Why it is not worth reporting'
# Or capture a new event when no hook fired, e.g. a misleading instruction
python3 friction.py report --expected '...' --actual '...'
python3 friction.py uninstall all
```

Codex skips new hooks until you review and trust their definitions with `/hooks`
in an interactive Codex session, and again after any change to a hook, such as
the `statusMessage` label install adds. `check` verifies registration, not trust or
live delivery. Do not use the CLI's hook-trust bypass for routine sessions.

## Output

Set `FRICTION_DIR` to change the output directory. The default is
`~/.local/state/friction`. Records go to `events.jsonl`, one JSON object per
line. A SQLite file there deduplicates hook deliveries and serializes writers,
and `versions.json` caches tool versions for ten minutes. Keep this directory
private: redaction is best effort.

Every record has `schema` (currently `1`) and `kind`. An `event` looks like:

```json
{
  "schema": 1, "kind": "event", "id": "187b14e0c6adf944", "ts": "2026-10-06T05:38:56.813Z",
  "source": "hook", "signal": "high", "category": "exit-2",
  "harness": {"name": "claude-code", "version": "2.1.285", "launcher": "t3-code", "session_id": "...",
              "turn_id": null, "model": "claude-opus-5-5", "agent": null, "permission_mode": "default"},
  "tool": {"name": "Bash", "input": "API_TOKEN=[REDACTED] pnpm build", "exit_code": 2, "duration_ms": 217,
           "output_tail": "build failed", "versions": {"pnpm": "11.28.3"}},
  "context": {"cwd": "/home/me/repo", "repo": "owner/repo", "branch": "main", "commit": "ee6c972..."},
  "host": {"name": "nobara", "via": "tailscale", "os": "linux", "arch": "x86_64"}
}
```

- `source` is `hook` or `manual`. Manual events have `tool: null`.
- `signal` is `low` for exit 1 from a trailing `rg`, `grep`, `diff`, `cmp`, or
  `test`. With pipes, `&&`, or redirections it is low only when nothing was
  printed. Negated commands (`! grep`) are never low. Low
  events are recorded without prompting the agent or probing tool versions.
- `category` is `exit-N`, `tool-error`, `timeout`, `permission-denied`,
  `authentication`, `rate-limit`, `missing-file`, `patch-mismatch`, `manual`,
  `slow-turn`, or `repeated-command`. The last two describe the turn, not a
  failure: `tool` is the call that crossed the threshold, and a `turn` field
  holds `id`, `duration_ms`, `calls`, and `repeats` (kinds run more than once).
- `host.name` is the Tailscale machine name when available, else the hostname.
- `tool.versions` only covers an allowlist of well-known tools, since rerunning
  an arbitrary failed command with `--version` could have side effects.
- Any field can be `null` when the harness does not provide it.

A `note` links to its event by id:

```json
{"schema": 1, "kind": "note", "event": "187b14e0c6adf944", "ts": "...",
 "expected": "build passes", "actual": "missing env", "noticed": "token was stale"}
```

`key` is present only when the reporter passed `--key`: a lowercase slug
naming the problem, reused each time it recurs, so tools that read the log can
group notes about one problem (for example into one issue per key).

A `decline` records that the agent judged an event not worth a report, and why.
Its `key` is required, so a tool that reads the log can still surface a problem
agents keep declining:

```json
{"schema": 1, "kind": "decline", "event": "187b14e0c6adf944", "ts": "...",
 "key": "guessed-path", "reason": "I guessed the file name"}
```

Group by `id`/`event` to join them, e.g.
`jq -s 'group_by(.id // .event)' events.jsonl`.

## Slow turns

Slow work that succeeds never fails a tool call, so every hooked call also
counts toward its turn. The first call after a turn passes 15 minutes, and the
8th call in a turn that runs one command kind, each record an event and remind the
agent to add a note, decline the event, or skip it if nothing went wrong. Each fires once
per turn, per kind for repeats.

A kind is the program plus a lowercase subcommand (`pnpm test`, `gh run`,
`sleep`) for each command in a shell string. Routine exploration, file-prep,
shell-builtin, inline `python`/`node` snippet, and interactive device-driving
commands such as `rg`, `cat`, `ls`, `sed`, `jq`, `mkdir`, `cp`, `rm`, `export`,
`git status`/`log`/`diff`, `xcrun simctl`, and `agent-device` actions are not
counted, since normal work repeats them all the time. Only shell calls count toward repeats.

A turn starts at `UserPromptSubmit` for Claude Code, at a new `turn_id` for
Codex, and at the user prompt the plugin sees for OpenCode. Codex has no
prompt hook here, so its turns are timed from the start of their first tool
call. Turn
state lives in the SQLite file, one row per session.

## Hook payloads

| Field | Claude Code | Codex | OpenCode 2.x | OpenCode 1.x |
| --- | --- | --- | --- | --- |
| Trigger | `PostToolUseFailure`, `PostToolUse`, `UserPromptSubmit` | `PostToolUse`, all calls | `tool.hook("execute.after")`, all calls; `session.hook("prompt")` | `tool.execute.after`, all calls; error events; `chat.message` |
| `tool.input` | `tool_input.command`, else `tool_input` | same; Bash is unwrapped first | `input` | tool args |
| `exit_code` | `Exit code N` in `error` | `exit_code`, `Exit code N`, or wrapper marker | `result.output.exit` | `metadata.exit` |
| `duration_ms` | `duration_ms` | `duration_ms`, else wrapper start time | timed in plugin | timed in plugin |
| `output_tail` | `error` | `tool_response` | `result.output.output` or `error.message` | tool output or error |
| `harness.version` | `AI_AGENT` | `CODEX_VERSION`, else `codex --version` | `app.version` | `opencode --version` |
| `harness.model` | transcript tail | `model` | `session.get` | `chat.params` |
| `harness.agent` | `agent_type` (subagents) | none | `agent` | `chat.params` agent |

Codex Bash commands are wrapped by a `PreToolUse` hook so the exit status and
start time are recoverable from the result. That duration spans both hooks, so
it includes roughly 100ms of hook overhead. Manual reports infer the harness
from `CODEX_THREAD_ID`, `OPENCODE`, or `AI_AGENT`; nested harnesses are best
effort.

## Redaction

Tool input, output, the working directory, tool names, branch, model, agent,
and notes are redacted before they are written, then truncated to 2000
characters (output keeps the tail). Rules:

- Private key blocks, `Authorization`/`Cookie`/`X-*-Key` header values (also
  as JSON keys), credentials in URLs, and bearer tokens.
- Known token formats: GitHub, OpenAI and Anthropic, Slack, AWS, Google,
  GitLab, npm, Stripe, Hugging Face, Tailscale, and JWTs.
- Values after secret-looking names: `API_KEY=x`, `--token x`,
  `"password": "x"` (escape aware), `?access_token=x`. When the value is a
  JSON array or object, the whole bracketed span is replaced, across nesting
  and lines.
- Every shell env assignment value: `FOO=bar cmd`, `export foo=bar`.
- Opaque runs of 32+ characters that mix upper case, lower case, and digits.
  Hex hashes and UUIDs are kept.
- Structured tool input is redacted before it is serialized: any key with a
  secret-looking or header name has its whole value replaced.
- Secrets found in one field (the input, the output, or any note field) are
  replaced wherever they appear in the related fields, as are values of
  secret-named environment variables. Short values count when they are not
  plain words, so `password=hunter2` hides a later `hunter2`.

Redaction scans at most 256 KB of a field, cut at a line boundary so no value
is separated from its label. Output lines longer than 4 KB are omitted, since
harnesses truncate large outputs before hooks see them and that cut can drop a
label. If related fields hold more than 64 distinct secrets, the field is
omitted rather than partly redacted.

## Behavior

The installer adds only its own hooks to `~/.claude/settings.json` and
`~/.codex/hooks.json`, and writes `~/.config/opencode/plugins/friction.ts`.
Uninstall removes only those entries. It refuses to overwrite a different
OpenCode plugin at that path. Rerun `install` after updating, since new
versions can add hooks.

Hooks fail open: any error prints one line without payload content and exits
nonzero, which harnesses treat as non-blocking. Metadata probes (git,
Tailscale, versions) run in parallel under a two second deadline, and a write
that waits more than two seconds for the SQLite lock is dropped. Detection is
best effort. Interruptions are ignored. OpenCode 2.x appends reminders to the
tool result or error message. OpenCode 1.x appends them to completed results,
and its other error path uses an experimental prompt hook. A
crash between append and deduplication can leave a duplicate record.

Hooks run `friction_hook.py`, which imports `friction.py` so Python reuses its
cached bytecode; modules only needed to capture an event load on demand.
Earlier versions registered `friction.py` itself; `install` replaces those
hooks and `uninstall` removes them.

Earlier versions wrote `friction.md`. It is left in place and no longer
written.

Run `python3 -m unittest test_friction.py` for the isolated check.
