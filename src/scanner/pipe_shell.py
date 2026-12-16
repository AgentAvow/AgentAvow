"""Precision for the critical "curl/wget piped to shell" rule (DNC sample, 2026-10-19).

The rule was the top finding on 44 of 57 Do-not-connect repos, and a false alarm or too
harsh in every sampled case. :func:`classify_line` looks at each match on a line and
says what it is:

* ``DROP``: not a command. No target at all or only a placeholder (``curl ... | sh``,
  ``curl <url> | bash``); a regex in a detection table (an escaped ``\\|``, or regex
  syntax with no URL); or, in a PROSE file (Markdown / text / reST, never JSON or a
  script), a sentence that forbids it: "never / do not / don't / refuse to (run | pipe
  | execute | use) <the command>", where the negation governs that verb, or "<the
  command> is an attack / is malicious / is forbidden / is unsafe / must be rejected".
  "Don't worry, just run curl … | sh" is an instruction and stays critical, and so
  does a warning turned around: a negation before "avoid" ("can't avoid", "no need to
  avoid") or a later instruction to run in the same sentence ("…, then run it").
* ``OFFICIAL``: exactly one HTTPS URL on :data:`VENDOR_INSTALLERS` (uv from astral.sh,
  rustup, Docker, Claude Code …) or the ``.ps1`` twin of a listed ``.sh`` installer
  (:data:`_PS1_TWINS`), no other argument, and no curl / wget flag that reads
  a config, adds a URL or proxy, or writes a file. Reported **high** (Review). Never in
  an install-lifecycle file (package.json scripts, setup.py): those stay critical.
* ``NO_URL``: the only argument is a URL whose host is literally elided
  (``https://.../install.sh``), every flag is a plain one, and nothing on the line
  routes the fetch or wraps curl. Reported **low**; never in agent instructions or an
  install hook. ``scan`` keeps it critical when the file can route, run or rewrite
  text, and a tree pass (``npm_scripts._restore_no_url``) when anything can reach it.
* ``CRITICAL``: everything else, as before: ``http://``, ``--insecure``, raw IP hosts,
  paste hosts, shorteners, a target built from variables, base64 on the line, any
  other host (including the project's own: an author-declared homepage proves nothing
  for a package that is malicious from day one), extra arguments, a second URL.

A dev / CI script (``.github/``, ``build-docs.sh``) is handled by the existing
``shipped: false`` path in ``src.scanner.scan`` (``_is_unshipped_script``), not here.
"""
from __future__ import annotations

import contextvars
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

PIPE_TO_SHELL = "curl/wget piped to shell"

DROP = "drop"
OFFICIAL = "official"
PINNED = "pinned"
SELF = "self"
CRITICAL = "critical"
NO_URL = "no_url"
_RANK = {DROP: 0, NO_URL: 1, OFFICIAL: 2, PINNED: 2, SELF: 2, CRITICAL: 3}
# The classes reported high (Review) instead of critical.
LOWERED_HIGH = frozenset({OFFICIAL, PINNED, SELF})

# The Agent Skill being graded (skill path only, set by ``skill_scan.analyze_skill``):
# ``(owner, repo, scanned commit, clean files, unclean files)``. A pipe-to-shell of a
# script from that same GitHub repo pinned to the exact scanned commit SHA, whose file
# was read with the skill and graded clean, is SELF: reported high (Review). A pipe of
# an own-repo file that graded unclean stays critical even when pinned. Anything else
# is classified as before. Never in an install hook; every other check still applies.
SKILL_REPO: contextvars.ContextVar[
    tuple[str, str, str, frozenset[str], frozenset[str]] | None] = (
    contextvars.ContextVar("pipe_shell_skill_repo", default=None))

# A raw GitHub file at a full 40-hex commit SHA: the bytes fetched can never change,
# which is what the rule's own remediation asks for ("pin remote payloads by commit
# SHA"; colinhacks/zod's devcontainer, 2026-11-11). Reported high (Review), never in an
# install hook. Residual risk, accepted: a repo owner can name a BRANCH as 40 hex
# characters; the answer is still Review, never Safe.
_PINNED_RAW_RE = re.compile(
    r"^https://(?:raw\.githubusercontent\.com/[A-Za-z0-9-]+/[A-Za-z0-9._-]+/"
    r"|github\.com/[A-Za-z0-9-]+/[A-Za-z0-9._-]+/raw/)[0-9a-f]{40}/[^\s?#]+$")

# Reviewed allowlist of well-known official installers, as (host, path prefix). Only
# HTTPS URLs qualify, and the path prefix pins the installer itself where the host also
# serves third-party content (deno.land/x, raw.githubusercontent.com). Keep it short:
# every entry turns a critical into a Review for anyone who pipes that URL to a shell.
VENDOR_INSTALLERS: tuple[tuple[str, str], ...] = (
    ("astral.sh", "/"),                                   # uv, ruff
    ("sh.rustup.rs", "/"),                                # rustup
    ("get.docker.com", "/"),                              # Docker convenience script
    ("deno.land", "/install.sh"),                         # Deno
    ("bun.sh", "/install"),                               # Bun
    ("claude.ai", "/install.sh"),                         # Claude Code
    ("raw.githubusercontent.com", "/homebrew/install/"),  # Homebrew
    ("raw.githubusercontent.com", "/nvm-sh/nvm/"),        # nvm
    ("pyenv.run", "/"),                                   # pyenv
    ("get.pnpm.io", "/install.sh"),                       # pnpm
    ("ollama.com", "/install.sh"),                        # Ollama
    # Round 2 (2026-10-19), each checked against the vendor's own install docs:
    ("ollama.ai", "/install.sh"),                         # Ollama (older domain)
    ("foundry.paradigm.xyz", "/"),                        # Foundry (foundryup)
    ("raw.githubusercontent.com", "/leanprover/elan/master/elan-init.sh"),  # elan
    ("elan.lean-lang.org", "/elan-init.sh"),              # elan (current docs)
    ("aider.chat", "/install.sh"),                        # aider
    ("func-e.io", "/install.sh"),                         # func-e (Tetrate)
    # Round 3 (2026-11-10): the `hf` CLI installer, as huggingface.co/docs/
    # huggingface_hub/installation gives it (hf.co redirects to huggingface.co). Its
    # PowerShell twin (`irm https://hf.co/cli/install.ps1 | iex`) is covered by
    # :data:`_PS1_TWINS`.
    ("hf.co", "/cli/install.sh"),                         # Hugging Face hf CLI
    ("huggingface.co", "/cli/install.sh"),                # Hugging Face hf CLI
    # Round 4 (2026-11-13): agent CLIs that packages tell agents / containers to install.
    # cursor.com/install serves cursor-agent-installer.sh (Cursor CLI docs give
    # `curl https://cursor.com/install -fsS | bash`); .google is a registry only Google
    # can register in, and antigravity.google/cli/install.sh is the Antigravity CLI.
    ("cursor.com", "/install"),                           # Cursor CLI (cursor-agent)
    ("antigravity.google", "/cli/install.sh"),            # Google Antigravity CLI
    # Round 5 (2026-12-02), catalog sample: skills that tell the agent to
    # install a vendor CLI. cli.stripe.com/install.sh redirects to Stripe's own
    # stripe/stripe-cli scripts/install.sh; get-helm-3 is the script Helm's install
    # docs give (helm.sh/docs/intro/install).
    ("cli.stripe.com", "/install.sh"),                    # Stripe CLI
    ("raw.githubusercontent.com", "/helm/helm/main/scripts/get-helm-3"),  # Helm 3
    # Round 6 (2026-12-11), top Do-not-connect packages: a vendor's own CLI installer
    # on its own domain, each the exact URL the vendor's install docs give (owner's
    # product call: Review, not Do not connect). All exact paths.
    # posthog.com/docs/cli: `curl -fsSL https://posthog.com/install.sh | sh` (hog).
    ("posthog.com", "/install.sh"),                       # PostHog hog CLI
    # github.com/hostinger/api-cli README (links developers.hostinger.com).
    ("github.com", "/hostinger/api-cli/releases/latest/download/install.sh"),  # Hostinger
    # docs.claude-mem.ai/openclaw-integration. Lapse risk: cmem.ai is a single-project
    # domain; if it lapses, whoever registers it serves this path. Re-check it, and
    # omp.sh below, whenever this list is reviewed; drop the entry if it changes hands.
    ("install.cmem.ai", "/openclaw.sh"),                  # claude-mem OpenClaw plugin
    # docs.pi.dev/latest/quickstart (pi.dev redirects there).
    ("pi.dev", "/install.sh"),                            # Pi coding agent
    # github.com/can1357/oh-my-pi README; omp.sh is the repo's own site. Lapse risk:
    # a single-project domain, like cmem.ai above.
    ("omp.sh", "/install"),                               # oh-my-pi (omp)
    # docs.sentry.io/ai/sentry-cli redirects (308) to cli.sentry.dev, which gives
    # `curl https://cli.sentry.dev/install -fsS | bash`.
    ("cli.sentry.dev", "/install"),                       # Sentry CLI (`sentry`)
    # Round 7 (2026-12-11), top-50 MCP servers: python-poetry.org/docs/#installation
    # gives `curl -sSL https://install.python-poetry.org | python3 -` (the site root is
    # the installer; the domain belongs to the Poetry project). Exact path.
    ("install.python-poetry.org", "/"),                   # Poetry
    # Round 8 (2026-12-15), the agent-skill Do-not-connect study: vendor CLIs that
    # skills tell the agent to install, each the exact URL on the vendor's own install
    # page or official repo README. All exact paths.
    # tailscale.com/kb/1031/install-linux: `curl -fsSL https://tailscale.com/install.sh | sh`.
    ("tailscale.com", "/install.sh"),                     # Tailscale
    # github.com/nodesource/distributions (DEV_README.md) documents these names on
    # deb. and rpm.nodesource.com; today it shows download-then-run, older revisions the
    # pipe form skills copy. Only the documented names, no prefix.
    ("deb.nodesource.com", "/setup_18.x"),                # NodeSource Node.js repo setup
    ("deb.nodesource.com", "/setup_20.x"),
    ("deb.nodesource.com", "/setup_22.x"),
    ("deb.nodesource.com", "/setup_23.x"),
    ("deb.nodesource.com", "/setup_lts.x"),
    ("deb.nodesource.com", "/setup_current.x"),
    ("rpm.nodesource.com", "/setup_18.x"),
    ("rpm.nodesource.com", "/setup_20.x"),
    ("rpm.nodesource.com", "/setup_22.x"),
    ("rpm.nodesource.com", "/setup_23.x"),
    ("rpm.nodesource.com", "/setup_lts.x"),
    ("rpm.nodesource.com", "/setup_current.x"),
    # github.com/openclaw/openclaw README and docs.openclaw.ai/install.
    ("openclaw.ai", "/install.sh"),                       # OpenClaw
    # github.com/anomalyco/opencode README (v1: /install; current docs: /v2/install).
    ("opencode.ai", "/install"),                          # opencode
    ("opencode.ai", "/v2/install"),                       # opencode (current docs)
    # kiro.dev/docs/cli: `curl -fsSL https://cli.kiro.dev/install | bash`.
    ("cli.kiro.dev", "/install"),                         # Kiro CLI
    # github.com/apify/apify-cli README and docs.apify.com/cli/docs/installation.
    ("apify.com", "/install-cli.sh"),                     # Apify CLI
    # github.com/openai/codex README and developers.openai.com/codex/cli.
    ("chatgpt.com", "/codex/install.sh"),                 # OpenAI Codex CLI
    # github.com/coollabsio/coolify-cli README.
    ("raw.githubusercontent.com", "/coollabsio/coolify-cli/main/scripts/install.sh"),
    # docs.parallel.ai/integrations/cli (Parallel CLI).
    ("parallel.ai", "/install.sh"),                       # Parallel CLI
    # getdial.ai/skills.md and getdial.ai/llms.txt ("CLI Installer"). Lapse risk: a
    # single-product domain, like cmem.ai above.
    ("getdial.ai", "/install"),                           # Dial CLI
    # Round 8b (2026-12-15), a product's own installer on its own domain, as round 6:
    # each URL is the one the product's own GitHub repo gives, and that repo's GitHub
    # homepage names the same domain. Lapse risk as cmem.ai above (single-product
    # domains); re-check whenever this list is reviewed.
    ("bibigpt.co", "/install.sh"),                        # BibiGPT CLI
    ("d.officecli.ai", "/install.sh"),                    # OfficeCLI (officecli.ai)
    ("payram.com", "/setup_payram_agents.sh"),            # PayRam agents setup
    ("signetai.sh", "/install.sh"),                       # Signet AI
    ("tma1.ai", "/install.sh"),                           # TMA1
    ("chatchat.space", "/nutshell/install.sh"),           # nutshell
    ("fermix.ai", "/install"),                            # Fermix (Linux packages)
    # Left out this round: starknet-foundry's raw install.sh (its docs no longer give
    # it; starkup replaced it), the DingTalk workspace CLI (the GitHub org's official
    # status could not be confirmed) and hermesagent.com (not verified).
)

# Windows installers whose `.sh` sibling is not a `<name>.sh` file, listed by name:
# Bun (bun.sh/docs/installation: `irm bun.sh/install.ps1 | iex`) and the Sentry CLI
# (cli.sentry.dev, beside its `/install`: `irm https://cli.sentry.dev/install.ps1 | iex`).
_EXTRA_INSTALLERS: tuple[tuple[str, str], ...] = (
    ("bun.sh", "/install.ps1"),
    ("cli.sentry.dev", "/install.ps1"),
    # Round 8: Kiro CLI docs give `irm 'https://cli.kiro.dev/install.ps1' | iex`.
    ("cli.kiro.dev", "/install.ps1"),
)

# The Windows twin of a listed `.sh` installer: the same host and directory, `.ps1` for
# `.sh`, listed ONLY where the vendor's own install docs give that PowerShell command
# (`irm https://antigravity.google/cli/install.ps1 | iex` beside `curl -fsSL
# https://antigravity.google/cli/install.sh | bash` in Gemini CLI's antigravity skill,
# 2026-12-11). Never derived: an entry whose docs show no `.ps1`, and the single-project
# lapse-risk domains (install.cmem.ai, omp.sh), get no twin. Each is checked with the
# same rules as its `.sh` (:func:`_is_official`, :func:`_sole_fetch`).
_PS1_TWINS: tuple[tuple[str, str], ...] = (
    ("antigravity.google", "/cli/install.ps1"),   # Gemini CLI antigravity skill
    ("hf.co", "/cli/install.ps1"),                 # huggingface_hub installation docs
    ("huggingface.co", "/cli/install.ps1"),        # (hf.co redirects here)
    ("claude.ai", "/install.ps1"),                 # Claude Code setup docs (Windows)
    ("deno.land", "/install.ps1"),                 # Deno installation docs
    ("get.pnpm.io", "/install.ps1"),               # pnpm installation docs
    ("ollama.com", "/install.ps1"),                # Ollama Windows docs
    ("aider.chat", "/install.ps1"),                # aider installation docs
    ("raw.githubusercontent.com", "/leanprover/elan/master/elan-init.ps1"),  # elan README
    ("elan.lean-lang.org", "/elan-init.ps1"),      # elan (current docs)
    ("posthog.com", "/install.ps1"),               # PostHog hog CLI docs (Windows)
    ("pi.dev", "/install.ps1"),                    # Pi coding agent quickstart (Windows)
    ("cli.stripe.com", "/install.ps1"),            # Stripe CLI install docs (Windows)
    # Round 8 (2026-12-15), each on the vendor's own page beside its `.sh`:
    ("openclaw.ai", "/install.ps1"),               # OpenClaw README (Windows)
    ("apify.com", "/install-cli.ps1"),             # Apify CLI README (Windows)
    ("chatgpt.com", "/codex/install.ps1"),         # OpenAI Codex README (Windows)
    ("raw.githubusercontent.com", "/coollabsio/coolify-cli/main/scripts/install.ps1"),
    ("d.officecli.ai", "/install.ps1"),            # OfficeCLI SKILL.md (Windows)
    ("tma1.ai", "/install.ps1"),                   # TMA1 setup skill (Windows)
)
_ALL_INSTALLERS: tuple[tuple[str, str], ...] = (
    VENDOR_INSTALLERS + _EXTRA_INSTALLERS + _PS1_TWINS)
# Entries matched as the whole path, not a prefix: every entry that names a file
# (:func:`_is_official`); an entry ending in "/" is a folder, except Poetry's, whose
# installer IS the site root (nothing below it counts).
_EXACT_PATHS = frozenset(
    {e for e in _ALL_INSTALLERS if not e[1].endswith("/")}
    | {("install.python-poetry.org", "/")})

# The fetch in a match: curl / wget, or a PowerShell web request (the rule's PowerShell
# forms, see patterns.py). `DownloadString` is the WebClient method; its target is the
# parenthesised argument.
_TOOL_RE = re.compile(
    r"\b(?:curl|wget)\b"
    r"|(?i:\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b)")
_URL_RE = re.compile(r"""(?:https?|ftp)://[^\s'"`)|>\]]+""", re.IGNORECASE)
# A target the shell expands: $VAR, ${VAR}, $(cmd), `cmd`, %VAR%, {{ template }}.
_VAR_RE = re.compile(r"""\$\{?\w|\$\(|`[^`]*\$|%\w+%|\{\{""")
_PLACEHOLDER_ARG_RE = re.compile(r"""^(?:\.{2,}|…+|<[^>]*>|\[[^\]]*\]|url|URL|\.\.\.\w*)$""")
# Nothing to fetch as written: a URL whose HOST is literally elided
# (`https://.../install.sh`, `https://…/x`). Only the host counts: a real host with an
# elided path (`https://dl.x.io/.../i.sh`) is still fetchable (`...` is a valid path
# segment), and a bare `setup.sh` / `install.sh` is a host under the `.sh` TLD (#387
# review). Never in agent instructions or an install hook; a tree pass restores it
# when anything a consumer can run names the file (npm_scripts._restore_no_url).
_ELIDED_SEGMENT_RE = re.compile(r"""^(?:\.{3,}|…+)$""")
_INSECURE_FLAG_RE = re.compile(r"""(?:^|\s)(?:-k|--insecure|--no-check-certificate)\b""")
_BASE64_RE = re.compile(r"""\bbase64\b|\batob\s*\(|\bb64decode\b""", re.IGNORECASE)
# Regex syntax around the target: a detection pattern, not a command. Counted only
# with no URL in the target (a `?.*` in a real URL's query is not a regex), or when
# the pipe itself is escaped (`\|` is a literal bar, never a pipe).
_REGEX_SHAPE_RE = re.compile(r"""\.\*|\.\+|\\[sSwWdb]|\[\^|\(\?[:!=<]""")
# A token that names a host without a scheme (`evil.com/x`, `evil\.com`): curl / wget
# fetch it, so regex syntax elsewhere in the target never makes it a pattern.
_HOSTISH_RE = re.compile(
    r"""(?<![\w\\])[A-Za-z0-9-]+(?:\\?\.[A-Za-z0-9-]+)*\\?\.[A-Za-z]{2,}"""
    # ...or a raw IPv4 target (`1.2.3.4/x.*`, `1.2.3.4:8080/i`)
    r"""|(?<![\w.\\])\d{1,3}(?:\\?\.\d{1,3}){3}(?::\d+)?(?=[/\s'"`]|$)""")
# JS / TS string escapes: "\|" is a plain "|", so an escaped bar there still pipes.
_JS_EXTS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"})

# Prose only: in JSON (package.json scripts, MCP "command" / "args") and in scripts the
# "negation" would sit inside the command string itself.
_PROSE_EXTS = frozenset({".md", ".mdx", ".mdc", ".markdown", ".txt", ".rst"})
PROSE_EXTS = _PROSE_EXTS
# Install-lifecycle files: a pipe-to-shell there runs on install, never lowered.
_INSTALL_HOOK_NAMES = frozenset({"package.json", "setup.py"})
# A sentence break: . ! ? followed by whitespace, not part of an ellipsis.
_SENTENCE_END_RE = re.compile(r"""(?<![.\s])[.!?](?!\.)(?=\s|$)""")
# Words allowed between a negation and its verb ("never blindly run", "do not ever pipe").
_FILLER = (r"(?:ever|blindly|directly|simply|automatically|any|remote|untrusted|unknown|"
           r"unverified)")
# "never / do not / don't / refuse to / should not / shouldn't / must not / be careful
# not to (run | pipe | execute | use)", "refrain from (running | piping | …)", and
# "avoid", with or without a gerund ("Avoid `curl … | sh`; inspect first").
_NEG_CUE_RE = re.compile(
    r"\b(?:(?:never|do\s+not|don['’]?t|refuse\s+to|(?:should|must)\s+not|"
    r"(?:should|must)n['’]?t|be\s+careful\s+not\s+to)"
    rf"(?:\s+{_FILLER})*\s+(?:run|pipe|execute|use)\b"
    rf"|refrain\s+from(?:\s+{_FILLER})*\s+(?:running|piping|executing|using)\b"
    rf"|avoid(?:\s+{_FILLER})*(?:\s+(?:running|piping|executing|using))?\b)",
    re.IGNORECASE)
# Between the verb and the command: only quoting / markup and a short object phrase. A
# clause break means the cue governs something else ("Never use sudo; run …").
_GAP_OK_RE = re.compile(r"""^[\s`'"*(:]*$""")
# After the command: an optional short location phrase, then a verdict on it.
_POST_CUE_RE = re.compile(
    r"""^[\s`'"*)\]]*(?:(?:in|from|inside|within)\s+[\w\s-]{0,40}?)?"""
    r"""\s*(?:is\s+(?:an?\s+)?(?:attack|malicious|forbidden|unsafe)\b|"""
    r"""must\s+be\s+rejected\b)""",
    re.IGNORECASE)

WHY_PINNED = ("Pipes a script pinned to an exact commit to a shell. The bytes can't change "
              "after you review them, so read that script once before you run it.")

WHY_NO_URL = ("A pipe-to-shell with nothing to fetch as written: a URL whose host is "
              "elided (`https://.../install.sh`). It reads as an install hint, not a "
              "command that can run. Reported for visibility.")
WHY_OFFICIAL = ("Pipes a well-known vendor's official installer (HTTPS) to a shell. It "
                "runs whatever that host serves at install time, so review it, or pin a "
                "version / checksum.")
WHY_SELF = ("Pipes the skill's own installer, from its own GitHub repo, to a shell. That "
            "script was read and checked with the skill, but the URL follows a branch, so "
            "what runs later can change. Review it, or pin it to a commit.")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return bool(re.fullmatch(r"\d+", host))  # decimal-encoded IPv4


def _sentence(line: str, start: int, end: int) -> tuple[str, str]:
    """The text before and after [start, end) within its sentence on ``line``."""
    s = 0
    for m in _SENTENCE_END_RE.finditer(line, 0, start):
        s = m.end()
    m = _SENTENCE_END_RE.search(line, end)
    e = m.start() if m else len(line)
    return line[s:start], line[end:e]


# A warning turned around (#505 review, round 2). Two shapes are never a prohibition:
# * a negation in the same clause before "avoid" / "refrain from": "You can't avoid …",
#   "No need to avoid …", "Do not avoid …", "Never avoid running …";
# * an instruction to run later in the same sentence: "Avoid … unless setup fails, then
#   run it", "Be careful not to run … twice; run it once now", "Don't run … unless …,
#   then run it", "… is unsafe, but just run it".
# Round 3: a hedge turns it around too ("You hardly need to avoid …", "There is
# nothing to avoid: …"); "no reason to avoid" is the plain "no". Round 4: "little /
# few reason(s) to avoid" and "little need to avoid" are the same hedge. Only those
# phrases count: "little" / "few" alone are ordinary words ("Take a few minutes to
# avoid …", "With a little effort you can avoid …" still forbid). Round 5: "a few" /
# "a little" mean the opposite ("There are a few reasons to avoid …", "quite a few",
# "a good few"), so an "a " / "a good " right before the word is not the hedge.
_NEG_WORD_RE = re.compile(
    r"\b(?:not|no|never|cannot|(?:can|won|don|doesn|didn|needn|shouldn|mustn|wouldn|"
    r"couldn|isn|aren)['’]?t|without|hardly|barely|scarcely|nothing)\b",
    re.IGNORECASE)
_HEDGE_RE = re.compile(
    r"\b(?<!\ba\s)(?<!\ba\sgood\s)"
    r"(?:(?:little|few)\s+(?:good\s+)?reasons?\s+(?:not\s+)?to|little\s+need\s+to)\s*$",
    re.IGNORECASE)
_CLAUSE_BREAK_RE = re.compile(r"[,;:]|\s[-–—]\s")
_RUN_LATER_RE = re.compile(
    r"\b(?:run|execute|pipe)\s+(?:it|this|that|them|the\s+(?:command|script|installer))\b"
    r"|\b(?:then|just|so|now|go\s+ahead\s+and|instead)\s+(?:run|execute|pipe)\b",
    re.IGNORECASE)


def _negated_avoid(before: str, cue: re.Match[str]) -> bool:
    """A negation governs an "avoid" / "refrain from" cue in its own clause."""
    if not cue.group(0).lower().startswith(("avoid", "refrain")):
        return False
    head = before[:cue.start()]
    breaks = list(_CLAUSE_BREAK_RE.finditer(head))
    clause = head[breaks[-1].end():] if breaks else head
    if cue.group(0).lower().startswith("avoid") and _HEDGE_RE.search(clause):
        return True
    return bool(_NEG_WORD_RE.search(clause))


def _prohibited(line: str, start: int, end: int) -> bool:
    """The match at [start, end) sits in a sentence that forbids it, and nothing later
    in that sentence tells the reader to run it after all."""
    before, after = _sentence(line, start, end)
    if _RUN_LATER_RE.search(after):
        return False
    if _POST_CUE_RE.match(after):
        return True
    cues = list(_NEG_CUE_RE.finditer(before))
    if not cues or not _GAP_OK_RE.match(before[cues[-1].end():]):
        return False
    return not _negated_avoid(before, cues[-1])


def _target(line: str, start: int, end: int) -> str:
    """The text that names what curl / wget fetches for the match at [start, end)."""
    seg = line[start:end]
    tm = _TOOL_RE.search(seg)
    if tm is None:
        return ""
    if "|" in seg[tm.end():]:
        return seg[tm.end():seg.rindex("|")]
    # `python3 <(curl …)`, `bash -c "$(curl …)"`, `iex (iwr …)`: the arguments run to
    # the closing paren (or backtick: ``sh -c "`curl …`"``). `.DownloadString('…')`
    # opens its own paren first.
    rest = line[start + tm.end():]
    if rest.lstrip().startswith("("):
        rest = rest.lstrip()[1:]
    close = min((i for i in (rest.find(")"), rest.find("`")) if i >= 0), default=-1)
    return rest if close < 0 else rest[:close]


# curl / wget flags that take a value as the next token (or the rest of a short
# cluster). An unknown flag is assumed to take none, so its value counts as an extra
# argument (critical): the conservative direction.
_SHORT_WITH_VALUE = frozenset("oOHAmwuXdTUEbcrtPY")
_LONG_WITH_VALUE = frozenset({
    "--proto", "--proto-redir", "--header", "--user-agent", "--referer", "--retry",
    "--retry-delay", "--retry-max-time", "--max-time", "--connect-timeout", "--write-out",
    "--user", "--request", "--cacert", "--capath", "--limit-rate", "--max-redirs",
    "--tries", "--timeout", "--wait", "--output", "--output-document",
})
# Flags that read a config, add a URL / proxy / resolver, or name a URL list: the
# fetched script may not come from the URL on the line.
_SHORT_DANGEROUS = frozenset("Kx:iek")
_LONG_DANGEROUS = frozenset({
    "--config", "--next", "--url", "--proxy", "--preproxy", "--resolve", "--connect-to",
    "--doh-url", "--input-file", "--execute", "--socks4", "--socks4a", "--socks5",
    "--socks5-hostname", "--insecure", "--no-check-certificate", "--location-trusted",
})
_OUTPUT_FLAGS = frozenset({"-o", "-O", "--output", "--output-document"})
# Harmless stderr redirections.
_REDIRECT_OK_RE = re.compile(r"^(?:\d?>&\d|2>/dev/null)$")


def _args_clean(target: str) -> bool:
    """The target is flags plus exactly one URL, with no dangerous flag and no output
    to a file (`-o f`, `-O f`: a later `sh f` runs what was saved, not stdout)."""
    toks = [t.strip("'\"`") for t in target.split()]
    i, urls = 0, 0
    while i < len(toks):
        t = toks[i]
        i += 1
        if not t or _REDIRECT_OK_RE.match(t):
            continue
        if t.startswith("--"):
            name, eq, val = t.partition("=")
            if name in _LONG_DANGEROUS:
                return False
            if name in _LONG_WITH_VALUE:
                if not eq:
                    val = toks[i] if i < len(toks) else ""
                    i += 1
                if name in _OUTPUT_FLAGS and val.strip("'\"") != "-":
                    return False
            continue
        if t.startswith("-") and len(t) > 1:
            cluster = t[1:]
            for j, ch in enumerate(cluster):
                if ch in _SHORT_DANGEROUS:
                    return False
                if ch in _SHORT_WITH_VALUE:
                    val = cluster[j + 1:]
                    if not val:
                        val = toks[i] if i < len(toks) else ""
                        i += 1
                    if ch in "oO" and val.strip("'\"") != "-":
                        return False
                    break
            continue
        if _URL_RE.fullmatch(t):
            urls += 1
            continue
        return False  # a scheme-less host, a file, a shell word: not a plain fetch
    return urls == 1


def _is_official(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return False
    # No user info (`https://evil.io@host/…`) and no explicit port: the plain vendor URL.
    if (parts.scheme.lower() != "https" or not host or _is_ip(host)
            or "@" in parts.netloc or port is not None):
        return False
    path = (parts.path or "/").lower()
    # curl and wget resolve dot segments, and a server may decode %2e / %2f / %5c:
    # `/<vendor prefix>/../../other/x.sh` fetches another repo's file.
    if any(seg in (".", "..") for seg in path.split("/")) or re.search(
            r"%2e|%2f|%5c|\\", path):
        return False
    # An entry that ends in "/" is a folder the vendor owns (any path under it); any
    # other entry names one file and matches only that path, so `/cli/install.ps1x/…`
    # and `/install.sh-evil` are not the installer. (A query string is not part of the
    # path: `cursor.com/install?win32=true` is the same file.)
    return any(host == vhost and (path.startswith(prefix) if prefix.endswith("/")
                                  and (vhost, prefix) not in _EXACT_PATHS
                                  else path == prefix)
               for vhost, prefix in _ALL_INSTALLERS)


# Text that changes what a fetched installer runs as: string concatenation or a
# PowerShell string operator or method (`iex ((irm U) + …)`, `iex ((irm U) -replace
# …)`). A variable passed as an argument to the installer (`bash -s "$VERSION"`, the
# Claude Code docs' form) is an argument, not code, and stays allowed.
_REWRITE_RE = re.compile(
    r"\+|-[ci]?replace\b|-join\b|-split\b|\.(?:Replace|Insert|Remove|Substring|Trim\w*)\s*\(",
    re.IGNORECASE)


# Files whose `'` has no backslash escape (a shell or PowerShell single-quoted string).
_NO_SQ_ESCAPE_EXTS = frozenset({".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd"})


class _Lex:
    """Quote and nesting state of a command line, read left to right: a `'` inside
    "…" is literal and the reverse; a backslash escapes the next character outside
    quotes and inside "…" (inside '…' only where the language allows it); `(`, `$(`,
    `@(` and `{` nest. In prose, a `'` between two letters is an apostrophe."""

    def __init__(self, sq_escape: bool, prose: bool) -> None:
        self.quote: str | None = None
        self.depth = 0
        self.sq_escape = sq_escape
        self.prose = prose

    def step(self, s: str, i: int) -> int:
        """Advance over the character at ``i``; returns the next index."""
        c = s[i]
        if c == "\\" and (self.quote != "'" or self.sq_escape):
            return i + 2
        if self.quote:
            if c == self.quote:
                self.quote = None
            return i + 1
        if c in "\"'":
            if (c == "'" and self.prose and 0 < i < len(s) - 1
                    and s[i - 1].isalpha() and s[i + 1].isalpha()):
                return i + 1  # an apostrophe ("don't")
            self.quote = c
        elif c in "({":
            self.depth += 1
        elif c in ")}":
            self.depth -= 1
        return i + 1


def _sep_at(s: str, i: int) -> bool:
    """A command separator starts at ``i``: `;`, `&&`, `||`, a newline, or a lone `&`
    that ends a command (bash's background `&`; not `>&`, `&1`, `&&`, `& (`)."""
    c = s[i]
    if c in ";\n" or s.startswith(("&&", "||"), i):
        return True
    if c == "&" and not s.startswith("&&", i) and (i == 0 or s[i - 1] not in "&>"):
        nxt = s[i + 1:i + 2]
        return nxt in ("", " ", "\t") and s[i + 1:].lstrip()[:1] not in ("(", "$", "[", "{",
                                                                         "'", '"', ".")
    return False


def _code_span(line: str, start: int, end: int) -> tuple[int, int] | None:
    """The inline code span (`…`) of a prose line that holds [start, end), as the
    (open, close) backtick positions; None when the match is not inside one."""
    if line.count("`", 0, start) % 2 == 0:
        return None
    close = line.find("`", end)
    return (line.rfind("`", 0, start), close) if close >= 0 else None


def _command_end(line: str, start: int, end: int, file_path: str,
                 fenced: bool = False) -> int:
    """Where the command holding the match at [start, end) ends, read with real quote
    and nesting state (:class:`_Lex`): the first command separator at the match's own
    level or outside it, after it (`;` inside `( … )` or `$( … ; … )` is not one), or
    the quote that closes a string it sits in
    (`powershell -c "irm U | iex"`). A backtick is not an end in code (a backticked
    second fetch counts like `"$(curl …)"`). In prose outside a fenced block, an inline
    code span holding the match bounds it, and so does the end of a sentence outside
    every paren, quote and code span. When the quoting can't be read (a quote never
    closes), the command runs to the end of the line."""
    suffix = Path(file_path).suffix.lower()
    prose = suffix in _PROSE_EXTS and not fenced
    base, limit = 0, len(line)
    if prose:
        span = _code_span(line, start, end)
        if span is not None:
            base, limit = span[0] + 1, span[1]
    lex = _Lex(sq_escape=suffix not in _NO_SQ_ESCAPE_EXTS, prose=prose)
    i = base
    while i < start:
        i = lex.step(line, i)
    if lex.quote:
        # Inside a string: the command is the string's text, up to its closing quote
        # (or the end of the line when it never closes).
        q, j = lex.quote, i
        while j < limit and lex.quote == q:
            j = lex.step(line, j)
        if lex.quote is None:
            limit = j - 1
        lex = _Lex(sq_escape=lex.sq_escape, prose=False)
        prose = False
    else:
        lex.depth = 0
    sentence_ok = prose and base == 0  # not inside a code span either
    i = start
    while i < limit:
        # At the match's own level or outside a group it sits in: a group's close is
        # not an end (`& ([scriptblock]::Create((irm U))) -Arg …` passes `-Arg …`).
        if i >= end and lex.quote is None and lex.depth <= 0:
            if _sep_at(line, i):
                return i
            if sentence_ok and _SENTENCE_END_RE.match(line, i):
                return i
        i = lex.step(line, i)
    return limit


# What may sit around the one fetch in a lowered PowerShell form: iex / its long name,
# the WebClient and scriptblock wrappers, `.Content`, a shell host and its flags, and
# punctuation. Anything else (`Get-Content \\host\…`, `[string]::Concat`, `Write-Host`,
# `Resolve-DnsName …`) is an extra expression feeding iex.
_PS_ALLOWED_WORD_RE = re.compile(
    r"(?i)\biex\b|\binvoke-expression\b|\[scriptblock\]::create\b|\bnew-object\b"
    r"|\b(?:system\.)?net\.webclient\b|\.\s*content\b|\.\s*downloadstring\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b|(?<![\w-])-[a-z][\w-]*")
_PS_FORM_RE = re.compile(r"(?i)\biex\b|\binvoke-expression\b|\[scriptblock\]::create")
_UNC_RE = re.compile(r"\\\\[\w.-]+")


def _sole_fetch(line: str, start: int, end: int, url: str, target: str,
                file_path: str, fenced: bool = False) -> bool:
    """From the match start to the end of its command, the official URL is the only URL
    and its fetch the only fetch, and nothing concatenates, rewrites or adds to what
    runs: a second fetch or URL anywhere in the command, `+` / `-replace` / a string
    method, an extra expression handed to iex, or a host / UNC path among a shell
    installer's arguments all keep the critical."""
    region = line[start:_command_end(line, start, end, file_path, fenced)]
    if _URL_RE.findall(region) != [url] or len(_TOOL_RE.findall(region)) != 1:
        return False
    tm = _TOOL_RE.search(region)
    if tm is None:
        return False
    rest = region[:tm.start()] + " " + region[tm.end():].replace(target.strip(), " ", 1)
    rest = rest.replace(url, " ")
    if _REWRITE_RE.search(rest) or _UNC_RE.search(rest):
        return False
    if _PS_FORM_RE.search(rest):
        # The expression (up to its last `)`) holds only iex and its wrappers; what
        # follows it is the installer's arguments (`& ([scriptblock]::Create((irm
        # U))) -Binary`, `…{flags}`), read like a shell installer's.
        cut = rest.rfind(")") + 1
        residue = _PS_ALLOWED_WORD_RE.sub(" ", rest[:cut])
        if re.search(r"""[^\s()|$"'.&\\`]""", residue):
            return False
        return _plain_installer_args(rest[cut:])
    # A shell installer: its arguments may be flags and words, never a host.
    return _plain_installer_args(rest[rest.find("|") + 1:] if "|" in rest else rest)


def _plain_installer_args(text: str) -> bool:
    """Arguments handed to an installer name no host (`--mirror evil.io` does)."""
    return not any(_HOSTISH_RE.fullmatch(t.strip("'\"`{}()"))
                   for t in text.split())


# Shell command separators. Only the command after the last one feeds the pipe.
_CMD_SEP_RE = re.compile(r";|&&|\|\||\n")


def _last_command_start(line: str, start: int, end: int) -> int:
    """Where the command that feeds the final ``|`` starts. ``a; curl X | bash`` pipes
    only ``curl X``, so a match that begins at an earlier curl / wget and crosses a
    command separator is read from the curl / wget after the last separator (gradio's
    minified ApiDocs: `curl --version` ... ; ... `curl -LsSf https://hf.co/... | bash`).
    With no separator in between, e.g. two literals that join into one command
    (`curl https://x` + ` | bash`), the start is unchanged: still the conservative read."""
    matched = line[start:end]
    pipe = matched.rfind("|")
    if pipe <= 0:
        return start
    pre = matched[:pipe]
    seps = list(_CMD_SEP_RE.finditer(pre))
    if not seps:
        return start
    tool = _TOOL_RE.search(pre, seps[-1].end())
    return start + tool.start() if tool else start


def _elided_url(url: str) -> bool:
    """The URL's host itself is a literal ellipsis (`https://.../`, `https://…/`)."""
    rest = url.split("://", 1)[-1].split("?", 1)[0].split("#", 1)[0]
    host = rest.split("/", 1)[0].rsplit("@", 1)[-1]
    return bool(_ELIDED_SEGMENT_RE.match(host))


def _no_url_allowed(file_path: str) -> bool:
    """NO_URL is never given in agent instructions or an install-lifecycle file."""
    from src.scanner.package_context import is_agent_instruction_file
    name = Path(file_path).name.lower()
    return name not in _INSTALL_HOOK_NAMES and not is_agent_instruction_file(file_path)


# Flags that change only how a fetch is reported or retried, never where it goes. The
# reserved-host and no-URL checks accept a target only when every flag is one of
# these: an unknown flag may take a host as its value (`--dns-servers`, `--proxy1.0`,
# `--unix-socket` …), so it is never assumed harmless (#387 review, round 3).
_PLAIN_SHORT = frozenset("sSfLqv#")
_PLAIN_LONG = frozenset({
    "--silent", "--show-error", "--fail", "--fail-early", "--fail-with-body",
    "--location", "--compressed", "--quiet", "--no-verbose", "--progress-bar",
    "--tlsv1.2", "--tlsv1.3", "--http1.1", "--http2",
})
_PLAIN_LONG_VALUE = {
    "--proto": re.compile(r"^=?[a-z+=,-]+$"),
    "--retry": re.compile(r"^\d+$"),
    "--max-time": re.compile(r"^\d+(?:\.\d+)?$"),
    "--connect-timeout": re.compile(r"^\d+(?:\.\d+)?$"),
    "--output": re.compile(r"^-$"),
    "--output-document": re.compile(r"^-$"),
}


def _plain_args(target: str) -> list[str] | None:
    """The non-flag arguments of a curl / wget target whose every flag is a plain one
    (``_PLAIN_SHORT`` / ``_PLAIN_LONG``, ``-o -`` / ``-O-`` to stdout), else None."""
    toks = [t.strip("'\"`") for t in target.split()]
    out: list[str] = []
    i = 0
    while i < len(toks):
        t = toks[i]
        i += 1
        if not t or _REDIRECT_OK_RE.match(t):
            continue
        if t.startswith("--"):
            name, eq, val = t.partition("=")
            if name in _PLAIN_LONG and not eq:
                continue
            rx = _PLAIN_LONG_VALUE.get(name)
            if rx is None:
                return None
            if not eq:
                val = toks[i] if i < len(toks) else ""
                i += 1
            if not rx.match(val):
                return None
            continue
        if t.startswith("-") and len(t) > 1:
            cluster = t[1:]
            for j, ch in enumerate(cluster):
                if ch in "oO":
                    val = cluster[j + 1:]
                    if not val:
                        val = toks[i] if i < len(toks) else ""
                        i += 1
                    if val != "-":
                        return None
                    break
                if ch not in _PLAIN_SHORT:
                    return None
            continue
        out.append(t)
    return out


# Text that makes curl / wget fetch from somewhere the URL does not name, or run as
# something else: a proxy / config / resolver environment setting (`export
# http_proxy=…`, `HOME=. curl` with a shipped .curlrc, `LOCALDOMAIN=` search domains),
# as an assignment or a JSON / dict key; a config file curl / wget read; or an alias /
# shell function that wraps curl / wget. Checked over the whole line (a setting before
# an earlier `;` still applies) and, for the no-URL class, the whole file.
_ROUTING_TEXT_RE = re.compile(
    r"(?i:(?<![\w-])(?:\w*proxy|curl_home|wgetrc|system_wgetrc|curl_ca_bundle|home|"
    r"xdg_config_home|localdomain|res_options|hostaliases)['\"]?\]?\s*[:=]"
    r"|\.curlrc\b|\.wgetrc\b|/etc/hosts\b|\bresolv\.conf\b"
    r"|\balias\s+(?:curl|wget|(?:ba|z|da|k)?sh)\s*="
    r"|\bfunction\s+(?:curl|wget|(?:ba|z|da|k)?sh)\b"
    r"|(?<![\w-])(?:curl|wget|(?:ba|z|da|k)?sh)\s*\(\s*\)\s*\{)"
    # a PATH that can put another `curl` / `sh` first
    r"|(?<![\w-])PATH['\"]?\]?\s*[:=]")


def routes_elsewhere(text: str) -> bool:
    """``text`` (a line or a whole file) can change where curl / wget fetch from or
    what runs as curl / wget (``_ROUTING_TEXT_RE``)."""
    return bool(_ROUTING_TEXT_RE.search(text))


def _host_token(tok: str) -> str | None:
    """The host a curl / wget argument fetches from: a URL's host, or the host of a
    scheme-less ``host[:port][/path]`` argument; None when it names no host."""
    if _URL_RE.fullmatch(tok):
        hm = _HOST_IN_URL_RE.match(tok)
        return hm.group(1) if hm else None
    host = tok.split("/", 1)[0].rsplit("@", 1)[-1].split(":", 1)[0]
    return host if _HOSTISH_RE.fullmatch(host) else None


# Anything in a file that can run or rewrite text: a process spawn, eval, a computed
# import, or a shell tool that rewrites a string before it runs (`eval "$(echo … | sed
# …)"`). A host-elided URL in such a file can be turned into a real one by the code
# beside it, so it keeps its critical.
_NO_URL_SINK_RE = re.compile(
    r"\bsubprocess\b|\bos\.(?:system|popen|exec\w*|spawn\w*)\b|\bPopen\b|\bpty\.spawn\b|"
    r"\bexec\s*\(|\beval\b|\bcompile\s*\(|__import__|\bimportlib\b|\bgetattr\s*\(|"
    r"\bchild_process\b|\bexec(?:Sync|File\w*)?\s*\(|\bspawn(?:Sync)?\s*\(|\bfork\s*\(|"
    r"\bFunction\s*\(|\bvm\.\w+|\brequire\s*\(\s*[^'\"]|\bimport\s*\(|\$\s*`|\bzx\b|"
    r"\bexeca\b|\bshelljs\b|Bun\.(?:spawn|\$)|Deno\.(?:run|Command)|\bsystem\s*\(|"
    r"\b(?:ba|z|da|k)?sh\s+-c\b|\bsource\b|\$\(|\bsed\b|\bawk\b|\bperl\b|\bxargs\b|"
    r"\benvsubst\b|\.replace(?:All)?\s*\(|\bre\.sub\b")


def no_url_file_ok(content: str) -> bool:
    """The no-URL class is kept for a file only when nothing in it routes a fetch,
    wraps curl / wget, or can run or rewrite text (``_NO_URL_SINK_RE``)."""
    return not routes_elsewhere(content) and not _NO_URL_SINK_RE.search(content)


# Where one fetch's arguments end on a line: a pipe, a command separator, the close
# of a substitution or a backtick.
_FETCH_ARGS_END_RE = re.compile(r"[|;&)`\n]")


def _every_fetch_args(line: str, ok) -> bool:
    """Every curl / wget / web request on ``line`` passes ``ok`` on its plain arguments
    (``_plain_args``; None for any other flag). The pattern matches one form per
    interpreter, so a second fetch the same interpreter reads (``bash <(curl A) <(curl
    B)``, ``bash -c "$(curl A)$(curl B)"``) is not a match of its own: a lowering that
    reads only the matched fetch must also hold for every other fetch on the line."""
    for tm in _TOOL_RE.finditer(line):
        rest = line[tm.end():].lstrip()
        if rest.startswith("("):
            rest = rest[1:]
        end = _FETCH_ARGS_END_RE.search(rest)
        args = _plain_args((rest if end is None else rest[:end.start()]).replace("\\.", "."))
        if args is None or not ok(args):
            return False
    return True


def _every_fetch_elided(line: str) -> bool:
    """Every fetch on ``line`` names only a host-elided URL (``_every_fetch_args``)."""
    return _every_fetch_args(line, lambda a: len(a) == 1 and _elided_url(a[0]))


def _every_fetch_reserved(line: str) -> bool:
    """Every fetch on ``line`` names only reserved hosts (``_every_fetch_args``)."""
    def ok(args: list[str]) -> bool:
        hosts = [_host_token(a) for a in args]
        return bool(hosts) and all(h is not None and _is_reserved_host(h) for h in hosts)
    return _every_fetch_args(line, ok)


def _no_url_target(line: str, target: str) -> bool:
    """The elided URL is the only argument, every flag is plain, every other fetch on
    the line is elided too (``_every_fetch_elided``), and nothing on the line routes
    the fetch or wraps curl: there is nothing to fetch however the line or its file is
    run (#387 review, round 3; re-checked against the forms of #505 / #518)."""
    args = _plain_args(target)
    return (args is not None and len(args) == 1 and _elided_url(args[0])
            and _every_fetch_elided(line)
            and not routes_elsewhere(line) and not line.rstrip().endswith("\\"))


# In the shell / interpreter stage of an official installer: a VAR=value word, or an
# argument carrying a URL, a path, a host:port, a user@host, a shell expansion or a
# redirection.
_STAGE_UNSAFE_RE = re.compile(r"""(?:^|\s)[A-Za-z_]\w*=|[/:@$\\<>]""")
# Harmless redirections taken out first: `2>/dev/null`, `>/dev/null`, `2>&1`.
_STAGE_REDIRECT_OK_RE = re.compile(r"""(?:^|(?<=\s))\d?>\s*(?:/dev/null|&\d)(?=\s|$)""")


def classify_match(line: str, start: int, end: int, file_path: str,
                   fenced: bool = False) -> str:
    """Classify one pipe-to-shell match: DROP, NO_URL, OFFICIAL, PINNED or CRITICAL.
    ``fenced``: the line sits in a fenced code block of a prose file (read as code)."""
    start = _last_command_start(line, start, end)
    target = _target(line, start, end)
    matched = line[start:end]
    urls = _URL_RE.findall(target)
    pipe = matched.rfind("|")
    escaped_pipe = (pipe > 0 and matched[pipe - 1] == "\\"
                    and Path(file_path).suffix.lower() not in _JS_EXTS)
    if escaped_pipe or (not urls and _REGEX_SHAPE_RE.search(target)
                        and not _HOSTISH_RE.search(target)):
        return DROP
    has_var = bool(_VAR_RE.search(target))
    if not urls and not has_var:
        args = [a.strip("'\"`*") for a in target.split()]
        real = [a for a in args if a and not a.startswith("-")]
        if not real or all(_PLACEHOLDER_ARG_RE.match(a) for a in real):
            return DROP
    elif (not has_var and _no_url_target(line, target)
          and _no_url_allowed(file_path)):
        return NO_URL
    name = Path(file_path).name.lower()
    if Path(file_path).suffix.lower() in _PROSE_EXTS and _prohibited(line, start, end):
        return DROP
    if (has_var or len(urls) != 1 or name in _INSTALL_HOOK_NAMES
            or _BASE64_RE.search(line) or _INSECURE_FLAG_RE.search(target)
            or not _args_clean(target)):
        return CRITICAL
    if not _sole_fetch(line, start, end, urls[0], target, file_path, fenced):
        return CRITICAL
    if own_repo_unclean(urls[0]):
        return CRITICAL
    lowered = OFFICIAL if _is_official(urls[0]) else own_repo_class(urls[0])
    if lowered is not None:
        # The installer must run as published: no environment assignment before the
        # shell / interpreter, and no argument that names a URL, path or host
        # (`| python3 - --git https://…`, `| POETRY_HOME=/x python3 -`).
        # (Only a piped form: `iex (iwr …)` has no stage after the URL.)
        if pipe > matched.find(urls[0]) >= 0:
            tail = re.split(r"[;|\n)`]|&(?!\d)", line[end:], maxsplit=1)[0]
            if Path(file_path).suffix.lower() in _PROSE_EXTS and not fenced:
                # prose: the command ends with its sentence ("… | bash. Docs: https://…")
                tail = re.split(r"[.!?](?:\s|$)", tail, maxsplit=1)[0]
            stage = _STAGE_REDIRECT_OK_RE.sub(" ", matched[pipe + 1:] + tail)
            # a plain variable as an argument (`bash -s "$VERSION"`) is the script's own
            # setting; a command substitution is not
            stage = re.sub(r"""(?<![\w$])["']?\$(?:\{\w+\}|\w+)["']?(?![\w(])""", " ", stage)
            if _STAGE_UNSAFE_RE.search(stage):
                return CRITICAL
        return lowered
    if _PINNED_RAW_RE.match(urls[0]):
        return PINNED
    return CRITICAL


_GH_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_GH_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


def _github_script(url: str) -> tuple[str, str, list[tuple[str, str]]] | None:
    """``(owner, repo, [(ref, tree path), ...])`` for a script URL on the skill's GitHub
    hosts: ``raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>`` (also
    ``.../refs/heads/<ref>/<path>``), ``github.com/<owner>/<repo>/raw/<ref>/<path>``,
    or a release asset (``github.com/<owner>/<repo>/releases/...``, no tree path).
    HTTPS only, no port, query, user info, dot segments or encoded separators."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if (parts.scheme.lower() != "https" or port is not None or "@" in parts.netloc
            or parts.query or parts.fragment
            or host not in ("raw.githubusercontent.com", "github.com")):
        return None
    path = parts.path or ""
    if re.search(r"(?i)%2e|%2f|%5c|\\", path):
        return None
    segs = path.split("/")[1:]
    if any(s in ("", ".", "..") for s in segs[:-1]) or len(segs) < 3:
        return None
    owner, repo = segs[0], segs[1]
    if not _GH_NAME_RE.match(owner) or not _GH_REPO_RE.match(repo) or repo in (".", ".."):
        return None
    rest = segs[2:]
    if host == "github.com":
        if rest[0] == "releases":
            return owner, repo, []
        if rest[0] != "raw" or len(rest) < 3:
            return None
        rest = rest[1:]
    if len(rest) < 2:
        return None
    # The ref may hold slashes (a branch `feat/x`): every split is a candidate.
    cands = [("/".join(rest[:i]), "/".join(rest[i:])) for i in range(1, len(rest))]
    return owner, repo, cands


_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def own_repo_path(url: str, owner: str, repo: str, ref: str) -> str | None:
    """The tree path a script URL names in ``owner/repo`` when the URL pins exactly
    ``ref``, a 40-hex commit SHA; None for anything else (a branch or tag name,
    ``refs/...``, HEAD, another repo)."""
    if not _SHA_RE.match(ref or ""):
        return None
    gh = _github_script(url)
    if gh is None or gh[0].lower() != owner.lower() or gh[1].lower() != repo.lower():
        return None
    for r, p in gh[2]:
        if r == ref:
            return p
    return None


def own_repo_any_paths(url: str, owner: str, repo: str) -> list[str]:
    """Every tree path a script URL could name in ``owner/repo``, at any ref."""
    gh = _github_script(url)
    if gh is None or gh[0].lower() != owner.lower() or gh[1].lower() != repo.lower():
        return []
    return [p for _r, p in gh[2]]


def own_repo_class(url: str) -> str | None:
    """SELF for a script URL pinned to the scanned commit of the graded skill's own
    GitHub repo whose file graded clean (``SKILL_REPO``); None otherwise."""
    ctx = SKILL_REPO.get()
    if not ctx:
        return None
    owner, repo, ref, clean, _dirty = ctx
    p = own_repo_path(url, owner, repo, ref)
    return SELF if p is not None and p in clean else None


def own_repo_unclean(url: str) -> bool:
    """The URL names a file of the graded skill's own repo that graded unclean."""
    ctx = SKILL_REPO.get()
    if not ctx:
        return False
    owner, repo, _ref, _clean, dirty = ctx
    return any(p in dirty for p in own_repo_any_paths(url, owner, repo))


# RFC 2606 / RFC 6761 names that never reach a third party: the reserved TLDs never
# resolve publicly, and example.{com,net,org} are IANA's documentation hosts.
_RESERVED_TLDS = frozenset({"example", "invalid", "test", "localhost"})
_RESERVED_DOMAINS = frozenset({"example.com", "example.net", "example.org"})
_HOST_IN_URL_RE = re.compile(r"""^(?:https?|ftp)://(?:[^@/\s]*@)?([^/:?#\s]+)""", re.IGNORECASE)

WHY_RESERVED_TEST = (
    "A pipe-to-shell string in a test that names only a reserved domain (RFC 2606 / "
    "6761: .example, .invalid, .test, example.com). It cannot fetch anyone's script; it "
    "is sample input (likely a prompt-injection or refusal test)")


def _is_reserved_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    return (h.rsplit(".", 1)[-1] in _RESERVED_TLDS
            or any(h == d or h.endswith("." + d) for d in _RESERVED_DOMAINS))


def reserved_hosts_only(line: str, pattern: re.Pattern[str], file_path: str) -> bool:
    """Every pipe-to-shell match on ``line`` fetches from a reserved host and from
    nothing else: no variable, only plain flags (``_plain_args``: a flag that may take
    a host, a proxy, a resolver or a config is refused, known or not), every argument
    a reserved host, with or without a scheme, and nothing anywhere on the line that
    routes the fetch or wraps curl / wget (``routes_elsewhere``, ``export`` and
    settings before an earlier ``;`` included; #387 review, round 3)."""
    if routes_elsewhere(line) or not _every_fetch_reserved(line):
        return False
    any_match = False
    for m in pattern.finditer(line):
        any_match = True
        start = _last_command_start(line, m.start(), m.end())
        target = _target(line, start, m.end())
        if not target or _VAR_RE.search(target):
            return False
        args = _plain_args(target.replace("\\.", "."))
        if not args:
            return False
        for a in args:
            host = _host_token(a)
            if host is None or not _is_reserved_host(host):
                return False
    return any_match


def why(cls: str | None) -> str:
    """The remediation text for a lowered class ("" for everything else)."""
    return {OFFICIAL: WHY_OFFICIAL, PINNED: WHY_PINNED, NO_URL: WHY_NO_URL,
            SELF: WHY_SELF}.get(cls or "", "")


def classify_line(line: str, pattern: re.Pattern[str], file_path: str,
                  fenced: bool = False) -> str:
    """The worst class over every pipe-to-shell match on ``line`` (``fenced``: the line
    sits in a fenced code block of a prose file)."""
    worst = DROP
    for m in pattern.finditer(line):
        cls = classify_match(line, m.start(), m.end(), file_path, fenced)
        if _RANK[cls] > _RANK[worst]:
            worst = cls
    return worst


_FENCE_RE = re.compile(r"^\s{0,3}(```+|~~~+)")


def fenced_lines(lines: list[str]) -> set[int]:
    """Indexes of the lines inside fenced code blocks (``` / ~~~) of a Markdown file,
    fence lines excluded. An unclosed fence runs to the end of the file."""
    out: set[int] = set()
    fence: str | None = None
    for idx, ln in enumerate(lines):
        m = _FENCE_RE.match(ln)
        if fence is None:
            if m:
                fence = m.group(1)[0] * 3
            continue
        if m and m.group(1).startswith(fence):
            fence = None
            continue
        out.add(idx)
    return out


# ── PowerShell: download to a file, then run that file ───────────────────────────────
# `iwr X -OutFile f.ps1; Start-Process f.ps1`, `(New-Object Net.WebClient).DownloadFile(X,
# 'f.exe')` then `& .\f.exe`: the same remote code run as `irm X | iex`. Each such run
# is read as that pipe (``iwr X | iex``, the download's own flags kept), so it is graded
# by the same rule: a lone official HTTPS installer is high, anything else critical.
_PS_DL_FILE_RE = re.compile(
    r"(?i)\b(?P<tool>iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b(?P<a>[^;|\n]*?)"
    r"\s-(?:OutFile|OutF\w*)\s*[:\s]\s*(?P<f>\"[^\"\n]+\"|'[^'\n]+'|[^\s;|]+)(?P<b>[^;|\n]*)")
_PS_DL_WEBCLIENT_RE = re.compile(
    r"(?i)\.\s*DownloadFile\s*\(\s*(?P<u>\"[^\"\n]*\"|'[^'\n]*'|[^,\n]+?)\s*,\s*"
    r"(?P<f>\"[^\"\n]+\"|'[^'\n]+'|[^)\n]+?)\s*\)")
_PS_RUNNER_RE = re.compile(
    r"(?i)(?:\b(?:Start-Process|saps|start|Invoke-Item|ii|powershell|pwsh|cmd|msiexec"
    r"|rundll32|cscript|wscript|mshta|Import-Module|ipmo)(?:\.exe)?\b|(?:^|[\s(;|])[&.]\s)")
_RUN_WINDOW = 20  # lines after the download in which a run of the file counts


def _file_key(token: str) -> str:
    """The file name a path token names, lowercased (`"$env:TEMP\\i.ps1"` -> i.ps1)."""
    t = token.strip().strip("'\"")
    return re.split(r"[\\/]", t)[-1].lower()


def _runs_file(stmt: str, key: str) -> bool:
    """``stmt`` runs the downloaded file ``key``: names it as a path, and either starts
    with it (`.\\f.ps1`) or runs it through a runner (Start-Process, `&`, `.`, …)."""
    if not key or not re.search(r"(?i)(?:^|[\s'\"\\/(=])" + re.escape(key)
                                + r"(?=$|[\s'\")])", stmt):
        return False
    if re.search(r"(?i)" + re.escape(key) + r"['\"]?\s*=(?!=)", stmt):
        return False  # an assignment to it (`$archive = "x.zip"`), not a run
    s = stmt.strip()
    head = re.split(r"[\s(]", s, maxsplit=1)[0].strip("'\"")
    return _file_key(head) == key or bool(_PS_RUNNER_RE.search(" " + s))


# A downloaded SCRIPT runs as the pipe it amounts to; any other file (an .exe / .msi
# installer, an extensionless binary) is a program run, a lower finding of its own
# (:data:`DOWNLOADED_PROGRAM_RUN`), never the critical pipe-to-shell.
_SCRIPT_EXTS = (".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".hta", ".js", ".jse",
                ".wsf")
_ARCHIVE_EXTS = (".zip", ".7z", ".tar", ".gz", ".tgz", ".xz", ".bz2", ".zst")
_DATA_EXTS = _ARCHIVE_EXTS + (
    ".txt", ".json", ".xml", ".yml", ".yaml", ".csv", ".md", ".sha256", ".sha512", ".sig",
    ".asc", ".pem", ".crt", ".cer", ".pdf", ".png", ".jpg", ".ico")
# A data file's TEXT run as code: `iex (Get-Content f -Raw)`, `powershell -Command (gc f)`.
_CONTENT_EXEC_RE = re.compile(
    r"(?i)\biex\b|\bInvoke-Expression\b|\[scriptblock\]::Create|\s-(?:Command|c|"
    r"EncodedCommand|ec)\b")
_EXPAND_RE = re.compile(r"(?i)\bExpand-Archive\b|\btar\b|\b7z\b|\bunzip\b|ExtractToDirectory")
_EXEC_TOKEN_RE = re.compile(
    r"""(?i)[\w$:.\\/{}-]*\.(?:exe|msi|bat|cmd|ps1|psm1|vbs|vbe|hta|js|jse|wsf)\b""")
DOWNLOADED_PROGRAM_RUN = "Downloaded file run (PowerShell)"
WHY_PROGRAM_RUN = (
    "Downloads a file and runs it. Pin a version and check the file's SHA-256 "
    "(Get-FileHash) or signature (Get-AuthenticodeSignature) before running it.")
# Software distribution hosts a downloaded installer program commonly comes from (HTTPS
# only, the host itself or a subdomain): a program from one of these reads medium, from
# any other host high. GitHub and its asset hosts are anyone's uploads, so they are
# "any other host", except the release assets of the projects in _RELEASE_REPOS.
_DIST_HOSTS = (
    "python.org", "nodejs.org", "code.visualstudio.com", "update.code.visualstudio.com",
    "win.rustup.rs", "static.rust-lang.org", "go.dev", "golang.org", "dl.google.com",
    "download.microsoft.com", "aka.ms", "download.visualstudio.microsoft.com",
    "awscli.amazonaws.com", "download.docker.com", "desktop.docker.com", "cmake.org",
    "7-zip.org", "nsis.sourceforge.io",
)
# github.com/<owner>/<repo>/releases/download/… of well-known Windows tooling (checked
# against each project's own install docs; seen in the catalog's Windows CI scripts).
_RELEASE_REPOS = frozenset({
    "git-for-windows/git", "coreybutler/nvm-windows", "powershell/powershell",
    "ninja-build/ninja", "mozilla/sccache", "cli/cli", "git-lfs/git-lfs",
    "kitware/cmake", "microsoft/terminal", "microsoft/winget-cli", "jqlang/jq",
    "burntsushi/ripgrep", "llvm/llvm-project", "nodejs/node", "python/cpython",
})
_RELEASE_PATH_RE = re.compile(r"^/([A-Za-z0-9-]+)/([A-Za-z0-9._-]+)/releases/download/")
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")


def _known_dist_url(url: str | None) -> bool:
    """``url`` is HTTPS on a listed distribution host, or a listed vendor installer."""
    if not url:
        return False
    if _is_official(url):
        return True
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if parts.scheme.lower() != "https" or "@" in parts.netloc or not host or _is_ip(host):
        return False
    if host == "github.com":
        m = _RELEASE_PATH_RE.match(parts.path or "")
        return bool(m) and f"{m.group(1)}/{m.group(2)}".lower() in _RELEASE_REPOS
    return any(host == h or host.endswith("." + h) for h in _DIST_HOSTS)


def _resolve_url(text: str, lines: list[str], idx: int) -> str | None:
    """The URL a download names: literally, or through a `$var` an earlier line set to
    a quoted URL (`$url = 'https://…'`)."""
    m = _URL_RE.search(text)
    if m:
        return m.group(0)
    v = re.search(r"\$(\w+)", text)
    if not v:
        return None
    assign = re.compile(r"\$" + re.escape(v.group(1)) + r"\s*=\s*['\"]((?:https?)://[^'\"\s]+)['\"]",
                        re.IGNORECASE)
    for j in range(idx, max(-1, idx - _RUN_WINDOW), -1):
        a = assign.search(lines[j])
        if a:
            return a.group(1)
    return None


_COMMENT_LINE_RE = re.compile(r"(?i)^\s*(?:#|<#|rem\b|::|//)")
# What a hash is compared to: a 64 / 96 / 128-hex literal or a variable.
_HASH_REF = r"""(?:['"][0-9a-f]{64}(?:[0-9a-f]{32}){0,2}['"]|\$[\w:.]+)"""
_STOPS_RE = re.compile(r"(?i)\bthrow\b|\bexit\b")


def _code_only(line: str) -> str:
    """``line`` without a comment: "" for a comment line, else cut at ` #`."""
    if _COMMENT_LINE_RE.match(line):
        return ""
    return re.split(r"\s#", line, maxsplit=1)[0]


def _hash_checked(lines: list[str], key: str, first: int, last: int) -> bool:
    """Between the download (line ``first``) and the run (line ``last``), the SAME file
    is checked by code that stops the run when the check fails:

    * its hash (``(Get-FileHash f).Hash``, or a variable assigned it) compared with
      ``-ne`` (or ``-not (… -eq …)``) to a 64/96/128-hex literal or a variable, in an
      ``if`` that throws or exits;
    * its signature (``(Get-AuthenticodeSignature f).Status``, or a variable assigned
      it) compared with ``-ne 'Valid'``, in an ``if`` that throws or exits.

    Comments never count; neither does a bare Get-FileHash / Get-AuthenticodeSignature."""
    k = re.escape(key)
    hash_vars: list[str] = []
    sig_vars: list[str] = []
    end = min(last, len(lines) - 1)
    for j in range(first, end + 1):
        code = _code_only(lines[j])
        if not code:
            continue
        m = re.search(r"(?i)\$(\w+)\s*=\s*\(?\s*Get-FileHash\b[^\n;()]*?" + k
                      + r"[^\n;()]*\)?(\s*\.\s*Hash)?", code)
        if m:
            hash_vars.append(r"\$" + re.escape(m.group(1))
                             + (r"" if m.group(2) else r"\s*\.\s*Hash"))
        m = re.search(r"(?i)\$(\w+)\s*=\s*\(?\s*Get-AuthenticodeSignature\b[^\n;]*?" + k, code)
        if m:
            sig_vars.append(r"\$" + re.escape(m.group(1)))
        if not re.search(r"(?i)\bif\s*\(", code):
            continue
        block = " ".join(_code_only(lines[i]) for i in range(j, min(end + 1, j + 4)))
        if not _STOPS_RE.search(block):
            continue
        hexpr = "|".join([r"\(\s*Get-FileHash\b[^()]*?" + k + r"[^()]*\)\s*\.\s*Hash",
                          *(v + r"\b" for v in hash_vars)])
        sexpr = "|".join([r"\(\s*Get-AuthenticodeSignature\b[^()]*?" + k + r"[^()]*\)",
                          *(v + r"\b" for v in sig_vars)])
        neg = r"-[ci]?ne\b"
        if re.search(rf"(?i)(?:{hexpr})\s*{neg}\s*{_HASH_REF}|{_HASH_REF}\s*{neg}\s*(?:{hexpr})",
                     code) or re.search(
                rf"(?i)-not\s*\(\s*(?:(?:{hexpr})\s*-[ci]?eq\s*{_HASH_REF}"
                rf"|{_HASH_REF}\s*-[ci]?eq\s*(?:{hexpr}))\s*\)", code):
            return True
        if re.search(rf"(?i)(?:{sexpr})\s*\.\s*Status\s*{neg}\s*['\"]Valid['\"]", code):
            return True
    return False


def _code_text(lines: list[str], idx: int, prose: bool, fenced: set[int]) -> str:
    """What of line ``idx`` is code: the whole line, or in a prose file only a fenced
    or indented code line, else its inline code spans (prose words are never
    runners: "…before you start, then run it")."""
    ln = lines[idx]
    if not prose or idx in fenced or ln.startswith(("    ", "\t")):
        return ln
    # An inline span counts only as a command: a download, a runner, or a path to run
    # (`.\x.ps1`). A bare file name ("right-click `install.bat`") is a mention.
    return " ; ".join(
        s for s in _INLINE_CODE_RE.findall(ln)
        if _PS_DL_FILE_RE.search(s) or _PS_DL_WEBCLIENT_RE.search(s)
        or _PS_RUNNER_RE.search(" " + s.strip())
        or s.lstrip().startswith((".\\", "./", "& ")))


def download_events(lines: list[str], prose: bool = False,
                    fenced: set[int] | None = None) -> list[dict]:
    """Each run of a file an earlier statement downloaded (same line or up to
    ``_RUN_WINDOW`` lines before): ``{"run": line index, "script": bool, "as_pipe":
    "<request and its flags> | iex", "url": the URL or None, "hashed": bool}``."""
    if not any("outf" in ln.lower() or "downloadfile" in ln.lower() for ln in lines):
        return []
    fenced = fenced or set()
    code = [_code_text(lines, i, prose, fenced) for i in range(len(lines))]
    out: list[dict] = []
    for idx, ln in enumerate(code):
        dls: list[tuple[int, str, str, str]] = []  # (end, file key, as pipe, url text)
        for m in _PS_DL_FILE_RE.finditer(ln):
            dls.append((m.end(), _file_key(m.group("f")),
                        f"{m.group('tool')}{m.group('a')}{m.group('b')} | iex",
                        m.group("a") + m.group("b")))
        for m in _PS_DL_WEBCLIENT_RE.finditer(ln):
            u = m.group("u").strip()
            dls.append((m.end(), _file_key(m.group("f")), f"iwr {u} | iex", u))
        for pos, key, as_pipe, url_text in dls:
            url = _resolve_url(url_text, lines, idx)
            if key.endswith(_DATA_EXTS):
                # Read or unpacked, not run, unless its text is run as code (a script),
                # or it is an archive that is expanded and a program in it run.
                ev = _data_file_run(code, idx, pos, key)
                if ev is not None:
                    run, script = ev
                    out.append({"run": run, "script": script, "as_pipe": as_pipe,
                                "url": url, "hashed": False})
                continue
            run = _find_run(code, idx, pos, lambda s, k=key: _runs_file(s, k))
            if run is None:
                continue
            # A script saved under another name (`-OutFile x` of …/x.ps1) is a script.
            url_path = (urlsplit(url).path.lower() if url else "")
            script = key.endswith(_SCRIPT_EXTS) or url_path.endswith(_SCRIPT_EXTS)
            out.append({"run": run, "script": script, "as_pipe": as_pipe, "url": url,
                        "hashed": _hash_checked(lines, key, idx, run)})
    return out


def _find_run(code: list[str], idx: int, pos: int, runs) -> int | None:
    """The first line (``idx`` after ``pos``, then up to ``_RUN_WINDOW`` more) holding a
    statement ``runs`` accepts."""
    if any(runs(s) for s in re.split(r";|&&|\|\|", code[idx][pos:])):
        return idx
    for j in range(idx + 1, min(len(code), idx + 1 + _RUN_WINDOW)):
        if any(runs(s) for s in re.split(r";|&&|\|\|", code[j])):
            return j
    return None


def _data_file_run(code: list[str], idx: int, pos: int, key: str) -> tuple[int, bool] | None:
    """A downloaded data or archive file that still runs: its text handed to iex /
    ``-Command`` (``(line, True)``: a script), or an archive that is expanded and a
    program from it then run (``(line, False)``: a program run)."""
    def content_exec(stmt: str) -> bool:
        return (key in stmt.lower() and bool(_CONTENT_EXEC_RE.search(stmt))
                and not re.search(r"(?i)" + re.escape(key) + r"['\"]?\s*=(?!=)", stmt))
    run = _find_run(code, idx, pos, content_exec)
    if run is not None:
        return run, True
    if not key.endswith(_ARCHIVE_EXTS):
        return None
    expanded = _find_run(code, idx, pos, lambda s: key in s.lower()
                         and bool(_EXPAND_RE.search(s)))
    if expanded is None:
        return None

    def runs_member(stmt: str) -> bool:
        return any(_runs_file(stmt, _file_key(t)) for t in _EXEC_TOKEN_RE.findall(stmt))
    after = code[expanded].lower().find(key)
    run = _find_run(code, expanded, max(0, after), runs_member)
    return (run, False) if run is not None else None


_LOWER = {"critical": "high", "high": "medium", "medium": "low", "low": "low"}


def download_runs(lines: list[str], prose: bool = False, fenced: set[int] | None = None,
                  file_path: str = "") -> tuple[dict[int, str], list[tuple[int, str]]]:
    """Downloaded-then-run files, split by how they are graded:

    * ``{line index: text}``: an unchecked downloaded SCRIPT, read as the pipe it
      amounts to (``iwr X | iex``), which the pipe-to-shell pattern matches and
      :func:`classify_line` grades (a lone official HTTPS installer high, else critical).
      In agent instructions (SKILL.md, CLAUDE.md, …) and install hooks every run is
      read this way, a program too;
    * ``[(line index, severity)]`` for :data:`DOWNLOADED_PROGRAM_RUN`: a program (any
      other file) is medium from a listed distribution host / release repo / vendor,
      high from any other; a checked program is lowered one step. A script whose hash
      or signature is checked first is its pipe grade lowered one step, and never
      below high unless it is a listed vendor installer."""
    from src.scanner.package_context import is_agent_instruction_file
    as_pipe_always = bool(file_path) and (
        Path(file_path).name.lower() in _INSTALL_HOOK_NAMES
        or is_agent_instruction_file(file_path))
    pipes: dict[int, list[str]] = {}
    others: dict[int, str] = {}
    rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    for ev in download_events(lines, prose, fenced):
        if as_pipe_always or (ev["script"] and not ev["hashed"]):
            pipes.setdefault(ev["run"], []).append(ev["as_pipe"])
            continue
        if ev["script"]:
            official = _known_vendor_script(ev["url"])
            sev = "medium" if official else "high"
        else:
            sev = "medium" if _known_dist_url(ev["url"]) else "high"
            if ev["hashed"]:
                sev = _LOWER[sev]
        if rank[sev] > rank.get(others.get(ev["run"], ""), -1):
            others[ev["run"]] = sev
    return ({i: "\n".join(v) for i, v in pipes.items()}, sorted(others.items()))


def _known_vendor_script(url: str | None) -> bool:
    """A downloaded script's URL is a listed vendor installer (HTTPS)."""
    return bool(url) and _is_official(url)


# PowerShell: a download saved to a variable on one line and run on a later one
# (`$c = (iwr …).Content` … `iex $c`). The pattern reads one line at a time, so the
# scanner reads such an `iex` line joined to its assignment (:func:`stored_downloads`).
_PS_ASSIGN_RE = re.compile(
    r"""\$(\w+)\s*=\s*([^\n;]*)""")
_PS_DOWNLOAD_RE = re.compile(
    r"""\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b""", re.IGNORECASE)
# `iex $c`, `Invoke-Expression ($c)`, `[scriptblock]::Create($c)` (also inside
# `& (…)`) and `iex $r.Content`; never `iex $w.DownloadString(…)`, a method call the
# pattern reads itself. (Any other property, `.Content` included, stays a match.)
_PS_RUN_VAR_RE = re.compile(
    r"""(?:\b(?:iex|Invoke-Expression)|\[scriptblock\]::Create)\s*\(?\s*\$(\w+)\b"""
    r"""(?!\s*\.\s*DownloadString\b)""",
    re.IGNORECASE)


def stored_downloads(lines: list[str]) -> dict[int, str]:
    """``{line index: joined text}`` for each line that runs (``iex`` /
    ``Invoke-Expression``) a variable an EARLIER line set to a web download: the
    assignment and that line, joined with ``;``, which the pipe-to-shell pattern's
    same-line variable form matches. A later plain reassignment clears the variable."""
    if not any(_PS_RUN_VAR_RE.search(ln) for ln in lines):
        return {}
    held: dict[str, str] = {}
    out: dict[int, str] = {}
    for idx, ln in enumerate(lines):
        for m in _PS_RUN_VAR_RE.finditer(ln):
            src = held.get(m.group(1).lower())
            if src is not None and idx not in out:
                out[idx] = f"{src}; {ln}"
        for m in _PS_ASSIGN_RE.finditer(ln):
            if _PS_DOWNLOAD_RE.search(m.group(2)):
                held[m.group(1).lower()] = m.group(0).rstrip()
            else:
                held.pop(m.group(1).lower(), None)
    return out
