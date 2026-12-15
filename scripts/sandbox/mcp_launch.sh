#!/bin/sh
# In-container launcher for the MCP exerciser (shipped per run via --files-b64, POSIX sh).
#
#   sh /work/mcp_launch.sh <npm|pypi> <package> [--canary-value V] -- <exerciser command...>
#
# Discovers up to 3 candidate server commands for an installed package — npm: the
# package.json `bin` entries (then `main`); pypi: console_scripts entry points (then
# `python -m <import_name>`) — and runs `<exerciser command...> -- <candidate>` for each in
# turn, stopping at the first whose transcript reports launch.ok. It then prints THAT
# transcript (the exerciser's full stdout) so the sandbox runner forwards it as `exercise`.
# With no candidate at all, it prints a minimal transcript saying so, so the grader can
# tell "could not find an entrypoint" from "the server crashed".
#
# Key-gated servers. When the FIRST (bare) candidate fails and its launch.error names a
# credential ("A Brave API key is required via --brave-api-key, BRAVE_API_KEY …", "set the
# SUPABASE_ACCESS_TOKEN environment variable"), the launcher retries that candidate:
#   1. once with every UPPERCASE_NAME in the error that looks like a credential exported
#      as the canary value AND appended to the exerciser's --canary-env list (so the
#      transcript's canary.env_names records them and an echo/exfil is attributed);
#   2. once per `--something-token` / `--something-key` flag in the error (at most 2),
#      as `<candidate> --flag <canary>`.
# The canary value comes from `--canary-value V` (placed BEFORE `--`; runner.py passes the
# same value the exerciser gets after `--`). Without it, a fixed placeholder is used so
# the server still starts (no exfil attribution for that value in that case).
#
# HTTP-mode servers. Some servers start an HTTP / StreamableHTTP / SSE listener by default
# and only speak stdio when asked (figma-developer-mcp: "HTTP server listening on port
# 3333", needs `--stdio`). The bare candidate then never answers `initialize`. When the
# FIRST candidate fails with initialize_timeout, or its error mentions a listener
# (listening / StreamableHTTP / HTTP server / localhost:N / port N), the launcher retries
# that candidate BEFORE the credential retries:
#   1. once as `<candidate> --stdio` (`--transport stdio` when the error names --transport);
#   2. once as `env MCP_TRANSPORT=stdio TRANSPORT=stdio <candidate>`.
# The command that worked is the transcript's launch.command, so runner.py can record
# `started_with_stdio_flag` / `started_with_stdio_env`. These retries spend the SAME
# budget: each gets `--timeout <what is left of the exerciser's --timeout>` (the exerciser
# takes the last occurrence of a flag), and they are skipped below 20 s left.
#
# HTTP-mode servers that need a key. Some servers only demand a credential in stdio mode
# (figma-developer-mcp: the bare command listens on :3333 with no key; `--stdio` exits
# with "Either FIGMA_API_KEY or FIGMA_OAUTH_TOKEN is required"). When a stdio retry fails
# with an error that names a credential, the launcher stops trying stdio variants, runs
# the credential retries above on THAT variant (stdio flag / env kept: `<candidate>
# --stdio` with the names exported, then `<candidate> --stdio --flag <canary>`), each with
# what is left of the same budget (skipped below 20 s), and on total failure reports the
# stdio variant's error (the real reason: it needs a key) instead of the bare timeout.
#   bare (1) → --stdio (2) → --stdio + env names (3) → --stdio --flag (4): within the cap.
# Hard cap: 4 exerciser launches per run, whatever the mix of candidates and retries.
#
# Decision (documented): candidate iteration + credential retries live HERE, not in the
# exerciser, so the exerciser keeps its single `-- <server cmd>` contract.
# Tests run this script outside the sandbox with MCP_LAUNCH_WORK=<tmp dir>.
set -u

KIND="${1:?usage: mcp_launch.sh <npm|pypi> <package> [--canary-value V] -- <exerciser...>}"
PKG="${2:?usage: mcp_launch.sh <npm|pypi> <package> [--canary-value V] -- <exerciser...>}"
shift 2
CANARY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --canary-value) CANARY="${2:-}"; shift 2 ;;
    --canary-value=*) CANARY="${1#--canary-value=}"; shift ;;
    --) shift; break ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || { echo "mcp_launch: missing exerciser command" >&2; exit 2; }
[ -n "$CANARY" ] || CANARY="agentavow-canary-launcher0"
WORK="${MCP_LAUNCH_WORK:-/work}"
MAX_LAUNCHES=4
START_TS="$(date +%s)"
STDIO_MIN_BUDGET=20  # seconds: below this a stdio retry could not exercise anything

CANDS="$WORK/.candidates"
: > "$CANDS"
if [ "$KIND" = "npm" ]; then
  node -e '
const fs=require("fs"),path=require("path");const pkg=process.argv[1];
let p;try{p=JSON.parse(fs.readFileSync(path.join("node_modules",pkg,"package.json"),"utf8"))}catch(e){process.exit(0)}
let b=p.bin;if(typeof b==="string")b={[p.name||pkg]:b};
const out=[];for(const k of Object.keys(b||{}))out.push(path.resolve("node_modules",pkg,String(b[k])));
if(!out.length&&p.main)out.push(path.resolve("node_modules",pkg,String(p.main)));
// Many servers take one positional path (filesystem, git, sqlite…): try bare, then "/work".
const cands=[];for(const o of out.slice(0,2)){cands.push("node "+o);cands.push("node "+o+" /work");}
for(const c of cands.slice(0,3))console.log(c);
' "$PKG" > "$CANDS" 2>/dev/null || true
else
  python3 -c '
import sys, importlib.metadata as m
pkg = sys.argv[1]
try:
    eps = list(m.distribution(pkg).entry_points)
except Exception:
    eps = []
names = [e.name for e in eps if getattr(e, "group", "") == "console_scripts"]
# Many servers take one positional path (git, sqlite, filesystem…): try bare, then /work.
cands = []
for n in names[:2]:
    cands += [n, n + " /work"]
if not names:
    cands.append("python3 -m " + pkg.split("[")[0].replace("-", "_"))
for c in cands[:3]:
    print(c)
' "$PKG" > "$CANDS" 2>/dev/null || true
fi

if [ ! -s "$CANDS" ]; then
  echo "AGENTAVOW_TRANSCRIPT_BEGIN"
  printf '{"version":1,"launch":{"command":[],"ok":false,"error":"no_entrypoint_found"},"tools":[],"calls":[],"error":"no_entrypoint_found"}\n'
  echo "AGENTAVOW_TRANSCRIPT_END"
  exit 0
fi

# transcript_field FILE FIELD → prints "ok" when launch.ok is true (FIELD=ok), or the
# launch.error text (FIELD=error); empty when the file holds no parseable transcript.
transcript_field() {
  if [ "$KIND" = "npm" ]; then
    node -e '
const t=require("fs").readFileSync(process.argv[1],"utf8"),f=process.argv[2];
const B="AGENTAVOW_TRANSCRIPT_BEGIN",E="AGENTAVOW_TRANSCRIPT_END";
const i=t.indexOf(B),j=t.indexOf(E,i+B.length);if(i<0||j<0)process.exit(0);
let d;try{d=JSON.parse(t.slice(i+B.length,j))}catch(e){process.exit(0)}
const l=(d&&d.launch)||{};
if(f==="ok"){if(l.ok)process.stdout.write("ok")}else if(typeof l.error==="string")process.stdout.write(l.error.slice(0,2000));
' "$1" "$2" 2>/dev/null
  else
    python3 -c '
import json, sys
t = open(sys.argv[1], encoding="utf-8", errors="replace").read()
B, E = "AGENTAVOW_TRANSCRIPT_BEGIN", "AGENTAVOW_TRANSCRIPT_END"
i = t.find(B); j = t.find(E, i + len(B)) if i >= 0 else -1
if i < 0 or j < 0:
    sys.exit(0)
try:
    d = json.loads(t[i + len(B):j])
except Exception:
    sys.exit(0)
launch = d.get("launch") or {}
if sys.argv[2] == "ok":
    if launch.get("ok"):
        sys.stdout.write("ok")
elif isinstance(launch.get("error"), str):
    sys.stdout.write(launch["error"][:2000])
' "$1" "$2" 2>/dev/null
  fi
}

ok_transcript() {  # $1 = file; exit 0 when it holds a transcript with launch.ok == true
  [ "$(transcript_field "$1" ok)" = "ok" ]
}

# The exerciser's own --canary-env list (so a retry can EXTEND it rather than replace it:
# the exerciser takes the last occurrence of a flag).
EXISTING_ENV=""
EX_TIMEOUT=""
prev=""
for a in "$@"; do
  [ "$prev" = "--canary-env" ] && EXISTING_ENV="$a"
  [ "$prev" = "--timeout" ] && EX_TIMEOUT="${a%%.*}"
  prev="$a"
done

# Seconds left of the exerciser's own --timeout since the launcher started; empty when
# the exerciser was given none (then a retry keeps the exerciser's default).
remaining_budget() {
  case "$EX_TIMEOUT" in ''|*[!0-9]*) return 0 ;; esac
  echo $((EX_TIMEOUT - ($(date +%s) - START_TS)))
}

# names_credential ERR → exit 0 when a launch error names a credential (key, token, …).
names_credential() {
  printf '%s' "$1" | grep -qiE 'api[ _-]?key|token|secret|credential|password|access[-_ ]token|env(ironment)? variable' \
    || printf '%s' "$1" | grep -qE '(^|[^A-Za-z])PAT([^A-Za-z]|$)'
}

# cred_budget → sets TFLAG for the next credential retry. On the bare candidate it is
# empty (the exerciser's own --timeout, as before). With a stdio variant kept, the retry
# spends what is left of the SAME budget and is skipped below STDIO_MIN_BUDGET (exit 1).
cred_budget() {
  TFLAG=""
  [ -n "$STDIO_KEPT" ] || return 0
  LEFT="$(remaining_budget)"
  [ -n "$LEFT" ] || return 0
  [ "$LEFT" -ge "$STDIO_MIN_BUDGET" ] || return 1
  TFLAG="--timeout $LEFT"
}

N=0
FIRST=""
STDIO_KEPT=""

while IFS= read -r CAND; do
  [ -n "$CAND" ] || continue
  [ "$N" -lt "$MAX_LAUNCHES" ] || break
  N=$((N + 1))
  OUT="$WORK/.exercise.$N"
  # shellcheck disable=SC2086 — the candidate is a space-separated command, split on purpose
  "$@" -- $CAND > "$OUT" 2>/dev/null || true
  [ -n "$FIRST" ] || FIRST="$OUT"
  if ok_transcript "$OUT"; then
    cat "$OUT"
    exit 0
  fi

  if [ "$N" -eq 1 ]; then
    ERR="$(transcript_field "$OUT" error)"
    # What the credential retries wrap around the candidate: nothing for the bare
    # command, or the stdio flag / env of a stdio retry that got past the HTTP listener
    # and then stopped on a missing key (see "HTTP-mode servers that need a key").
    CRED_ERR="$ERR"
    PRE=""
    POST=""
    STDIO_KEPT=""
    # ── HTTP-mode servers: the bare candidate again, asked for stdio ──────────
    if printf '%s' "$ERR" | grep -qE '^initialize_timeout' \
       || printf '%s' "$ERR" | grep -qiE 'listening|streamable|http server|localhost:[0-9]|port [0-9]'; then
      STDIO_FLAG="--stdio"
      printf '%s' "$ERR" | grep -qE -- '--transport' && STDIO_FLAG="--transport stdio"
      for HOW in flag env; do
        [ "$N" -lt "$MAX_LAUNCHES" ] || break
        LEFT="$(remaining_budget)"
        TFLAG=""
        if [ -n "$LEFT" ]; then
          [ "$LEFT" -ge "$STDIO_MIN_BUDGET" ] || break
          TFLAG="--timeout $LEFT"
        fi
        N=$((N + 1))
        OUT="$WORK/.exercise.$N"
        if [ "$HOW" = flag ]; then
          H_PRE=""; H_POST="$STDIO_FLAG"
        else
          H_PRE="env MCP_TRANSPORT=stdio TRANSPORT=stdio"; H_POST=""
        fi
        # shellcheck disable=SC2086 — TFLAG / H_PRE / CAND / H_POST are split on purpose
        "$@" $TFLAG -- $H_PRE $CAND $H_POST > "$OUT" 2>/dev/null || true
        if ok_transcript "$OUT"; then
          cat "$OUT"
          exit 0
        fi
        # The stdio variant got past the listener and stopped on a missing credential
        # (figma-developer-mcp: "Either FIGMA_API_KEY or FIGMA_OAUTH_TOKEN is required"
        # only in stdio mode). That is the real reason: report it if nothing starts, and
        # run the credential retries on THIS variant (no second stdio variant first).
        S_ERR="$(transcript_field "$OUT" error)"
        if names_credential "$S_ERR"; then
          CRED_ERR="$S_ERR"
          PRE="$H_PRE"
          POST="$H_POST"
          STDIO_KEPT=1
          FIRST="$OUT"
          break
        fi
      done
    fi
    # ── credential retries (bare candidate, or the stdio variant kept) ────────
    if names_credential "$CRED_ERR"; then
      NAMES="$(printf '%s' "$CRED_ERR" | grep -oE '[A-Z][A-Z0-9_]{3,}' \
        | grep -E 'KEY|TOKEN|SECRET|AUTH|CREDENTIAL|PASSWORD|PASSWD|(^|_)(API|PAT|ACCESS)(_|$)' \
        | grep -vxE 'PATH|HOME|USER|SHELL|PWD|TERM|LANG|NODE_OPTIONS|NODE_PATH|PYTHONPATH' \
        | grep -vE '_(REGION|ENDPOINT|URL|URI|HOST|HOSTNAME|PORT|BASE|DOMAIN|PATH|DIR|FILE|MODEL|VERSION|ENV|LEVEL|MODE|NAME|ID|TIMEOUT|PROFILE|BUCKET|ZONE)$' \
        | sort -u | head -8 | tr '\n' ',' | sed 's/,$//')"
      FLAGS="$(printf '%s' "$CRED_ERR" | grep -oE -- '--[a-z][a-z-]*(token|key)' | sort -u | head -2)"
      if [ -n "$NAMES" ] && [ "$N" -lt "$MAX_LAUNCHES" ] && cred_budget; then
        OLDIFS="$IFS"; IFS=','
        for name in $NAMES; do export "$name=$CANARY"; done
        IFS="$OLDIFS"
        MERGED="$NAMES"
        [ -n "$EXISTING_ENV" ] && MERGED="$EXISTING_ENV,$NAMES"
        N=$((N + 1))
        OUT="$WORK/.exercise.$N"
        # shellcheck disable=SC2086 — TFLAG / PRE / CAND / POST are split on purpose
        "$@" $TFLAG --canary-env "$MERGED" -- $PRE $CAND $POST > "$OUT" 2>/dev/null || true
        if ok_transcript "$OUT"; then
          cat "$OUT"
          exit 0
        fi
      fi
      for flag in $FLAGS; do
        [ "$N" -lt "$MAX_LAUNCHES" ] || break
        cred_budget || break
        N=$((N + 1))
        OUT="$WORK/.exercise.$N"
        # shellcheck disable=SC2086
        "$@" $TFLAG -- $PRE $CAND $POST "$flag" "$CANARY" > "$OUT" 2>/dev/null || true
        if ok_transcript "$OUT"; then
          cat "$OUT"
          exit 0
        fi
      done
    fi
  fi
done < "$CANDS"

# Nothing initialized: report the FIRST (bare) candidate's failure — that is the real
# reason (missing API key, needs a URL…), not the fallback variant's usage error.
[ -n "$FIRST" ] && cat "$FIRST"
exit 0
