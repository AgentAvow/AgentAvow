# AgentAvow + Claude Code: check tools before you connect them

AgentAvow checks MCP servers, packages and skills before your AI agent connects to
them. You get a clear answer (Safe to connect, Review before you connect or Do not
connect), the reason, and two scores: trust and adoption.

There are two opt-in ways to make "check it before you connect it" automatic. Both
need the AgentAvow MCP connector added first:

```bash
claude mcp add --transport http agentavow https://agentavow.com/mcp
```

Both are **your** configuration. AgentAvow's MCP server never forces a check: that
would be a prompt-injection vector, and it is not how this works. You opt in, and you
stay in control.

---

## Option 1: the CLAUDE.md rule (lightest touch)

Copy the one line from `CLAUDE.md-rule.md` into your `~/.claude/CLAUDE.md`. Done.
Now when you ask to install or connect something, the agent checks it first and
tells you the answer before going on.

**Test it:** in a fresh session, say *"add the deepwiki MCP server at
https://mcp.deepwiki.com/mcp"*. The agent should check it with AgentAvow and tell you
the answer before doing anything else.

---

## Option 2: the SessionStart hook (automatic)

At the start of each session, it checks every HTTP MCP server you've configured that
hasn't been checked yet, and shows the answer. Nothing to remember.

**Install:**
```bash
mkdir -p ~/.claude/hooks
cp agentavow_precheck.py agentavow_pretool_gate.py agentavow_pre_install.py agentavow_shell_guard.py ~/.claude/hooks/
chmod +x ~/.claude/hooks/agentavow_precheck.py ~/.claude/hooks/agentavow_pretool_gate.py ~/.claude/hooks/agentavow_pre_install.py
```
Then merge the contents of `settings.hooks.json` into `~/.claude/settings.json`
(under the `hooks` key; keep any hooks you already have). Its `PreToolUse` block is
the per-call gate (below); leave it out for session-start answers only.
`agentavow_shell_guard.py` is not a hook of its own: `agentavow_pre_install.py` reads
it from the same folder, to ask you before a command changes AgentAvow's own files.

**Test it:**
1. Direct run, no Claude needed, after you've added at least one HTTP MCP server:
   ```bash
   echo '{}' | python3 ~/.claude/hooks/agentavow_precheck.py
   ```
   You should see a JSON object with a one-line `systemMessage` summary and an
   `additionalContext` block that lists each new MCP server with its answer (Safe to
   connect, Review before you connect or Do not connect), the reason and its trust
   score. Run it again: servers already checked are cached
   (`~/.cache/agentavow/scanned.json`), so the second run is silent.
2. End to end: add a new MCP server (`claude mcp add --transport http foo <url>`),
   then start a **new** session. The hook checks `foo` and you'll see a line like:
   `⚠️ MCP 'foo' (<url>): Review before you connect — one high finding: … · AgentAvow 66/100`

**Guarantees:** warn-only (it never stops a session), fail-open (a check error or an
unrecognized config stays silent), and it checks each endpoint once. A server
AgentAvow can't read (one that needs sign-in, for example) is reported once as "not
checked" and left alone for a week. A server whose check has no answer in time is
named as still being checked and asked about again at the next session start until
its answer shows (at most 5 starts or 24 hours, then reported once as "not checked:
check timed out"). Servers on localhost or a private network are never sent anywhere,
a URL whose path looks like it carries a secret is withheld, and credentials and query
strings are stripped from a URL before it leaves your machine.

What leaves your machine: the server URL or package name being checked, and a random
install ID, a code made up once on your machine that isn't tied to you, your account or
your files. Once a day the session-start hook also sends that install ID with the plugin
version and the app type (desktop, CLI, SDK or cloud), and nothing about your tools or
code, so we can count how many machines the plugin protects. To turn both off, set
`AGENTAVOW_ANON_ID=off`.

---

## The per-call gate (`agentavow_pretool_gate.py`)

On Do not connect, Claude Code asks before you install it, and stops calls to a server
that's already connected, unless you allow that server. This gate is the second half.

It runs before each MCP tool call and acts on the result the session-start hook
stored. It calls AgentAvow only to check a server that has no answer yet, in the
background, and to see whether a server's skills changed.

- **Deny** when the server's answer is Do not connect (a critical finding, a planted
  credential leaving the sandbox, a known-malicious package) or its trust score is in
  the `blocked` tier (0 to 10 out of 100). The reason leads with the answer and gives
  the score and the report link.
- **Ask** when a remote server now serves a definition for this tool that differs
  from the one that was checked, or a tool the check never saw. The gate re-fetches
  `tools/list` from the server itself (at most once per server per 15 minutes) and
  works out the per-tool digest again, to compare with the one in the signed
  attestation. It also asks when no verified answer is on file for a server the pre-check
  covers, or the answer is older than 30 days; the server is checked in the background
  meanwhile. In Claude Code, one yes holds for that server until the session ends; in Grok
  Build and Gemini CLI each call asks. When there is no answer only because AgentAvow
  itself failed, was slow or is still checking, and nothing speaks against the server, the
  call runs with one quiet line per session instead (since 0.1.95; the plugin README lists
  the exceptions).
- **Allow**, silently, in every other case: a server the pre-check could not check at
  this session start (a one-line note; an old or out-of-shape placeholder, one
  without a valid local MAC, or one beside a missing or edited `gate-denied.json` asks
  instead), a stdio server (answer only), any error or timeout.

The check protects against edits by the agent and against corruption, not against
other software running on this machine as you, which can also read the allow key.

Settings, all optional, read from the environment and never sent anywhere:
`AGENTAVOW_GATE_DENY_BELOW` (default: the `blocked` tier; a number such as `51` or a
tier name such as `minimal`; `off` never denies), `AGENTAVOW_GATE_RECHECK_SECONDS`
(default `900`), `AGENTAVOW_GATE=off` (turns the gate off).

Test it without Claude, with a checked server named `example` in your config:
```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"mcp__example__some_tool","session_id":"t","tool_input":{}}' \
  | python3 ~/.claude/hooks/agentavow_pretool_gate.py
```
Silence means allow; a deny or ask is a JSON object with a `permissionDecision`.

**Prefer a plugin?** The same hooks ship in the AgentAvow Trust plugin, with the
connector and a `/scan` command: `/plugin marketplace add AgentAvow/AgentAvow`, then
`/plugin install agentavow-trust@agentavow`. Use one or the other, not both.

**Scope:** covers remote HTTP(S) MCP servers (checked as a live endpoint) and local
stdio servers launched from a published package: `npx` / `bunx` (npm) and `uvx` /
`pipx` (PyPI), including scoped names and pinned versions. Servers that run a
hand-written script (`node server.js`, `python server.py`) have no published package
to check and are skipped.
