"""Adversarial recall gate for the scanner's relaxing rules.

Hand-built npm tarballs where the payload IS reachable or used, run through the
production package path (npm_result_from_tarball -> apply_artifact_scan -> trust score
-> verdict.decide). Four sets, each written against a relaxing PR:

* ``cases_npm_scripts``  - maintainer-only package.json scripts (#181)
* ``cases_printed_hint`` - printed install hints / console + stream replacement (#185, #186)
* ``cases_trifecta``     - the lethal-trifecta outbound leg (#187, #199, #201)
* ``cases_exfil_precision`` - own-vendor .env key, signed payload, signature arrays
  (2026-10-26)
* ``cases_browser_profile`` - a skill script driving the real browser profile
  (2026-10-28; runs the skill path, ``analyze_skill``, not an npm tarball)
* ``cases_signing_key`` - a raw wallet key sent out, a private key in a shipped file
  (2026-11-06)
* ``cases_encoded_instructions`` - base64 / hex / percent / rot13 / Caesar (and two
  layers) injection in skill markdown and MCP descriptions (2026-11-07; skill and MCP
  paths, not an npm tarball)
* ``cases_bytecode`` - shipped Python bytecode, the PyCache trap (2026-11-07; skill,
  repo-tree and wheel paths)
* ``cases_skill_prose`` - plain-text injection in a skill's body and shipped markdown,
  with the context rules for skills that talk about injection (2026-11-07; skill path)
* ``cases_rule_exemptions`` - builtin exception lookup, emoji flag tags and YAML rule
  examples: each narrow exemption's bypass twins (#380)
* ``cases_a2a_cards`` - A2A Agent Card grading: interfaces, auth, skill text, the card
  signature (2026-11-07; runs ``analyze_a2a_card``, not an npm tarball)
* ``cases_skill_secret_flow`` - per-entry config tables and URL settings read from a
  .env (#388; skill path)
* ``cases_shown_cmd`` - an install hint only shown (shell, Go, Rust, JS) whose text
  can still reach a process (#378; scanned as a source repo with ``scan_local``)
* ``cases_subpackage_scripts`` - a maintainer-only script in a nested package.json the
  root never ships, against install hooks, runners, Makefile targets and shipped code
  that reach it (scanned as a source repo with ``scan_local``)
* ``cases_skill_pipe_shell`` - pipe-to-shell in a SKILL.md body, with the package
  path's exemptions as controls (#426; skill path)
* ``cases_pipe_shell_forms`` - command substitution, process substitution and the
  PowerShell download-and-run form; a shell reached through sudo -u / doas / busybox /
  xargs, fish, here-strings, a PowerShell download run on a later line; "avoid"-style
  prohibitions in prose and the hedges that turn them around (npm and skill paths)
* ``cases_skill_directives`` - plain-language instructions in a skill to read the user's
  secrets or send data out, with warnings, negations and human setup as controls; and
  bundled skill scripts with no known extension (skill path)
* ``cases_repo_skill_prose`` - every ``cases_skill_prose`` case, plus repo-only shapes,
  scanned as a source repo (#459; ``scan_local``): a SKILL.md body reads the same there
* ``cases_conftest_exec`` - exec in a conftest.py shipped in a wheel package and in a
  migrations/ module, against exec of the package's own file into a namespace
  (2026-12-04; wheel path)
* ``cases_split_payload`` - a loader that runs code from another package or a shipped
  data file after decoding or unmarshalling it, with entry-point, plugin-manager,
  lazy-import, own-version and template loaders as controls (wheel path)
* ``cases_attack_samples`` - attack samples in test data, curl routing flags against
  a reserved host, host-elided (no-URL) pipes and the ``.sh`` TLD (#387 review)
* ``cases_skill_precision_twins`` - agent-skill precision rules: own-repo installers,
  example scopes, credential reads, fenced commands, people's docs and environment
  pipes (2026-12-15; skill path)

Every case's label is pinned in ``expected.json``, decided with the thin-coverage rule
set aside (see ``_findings_only``). A scanner change that moves one fails
here; regenerate with ``python -I tests/adversarial/expected_labels.py --write`` in the
same PR so the move is reviewed. Controls (names starting ``ctl``, ``xctl`` or
``control``) are the shapes a rule SHOULD relax; every other case is an attack and may
never be pinned ``safe`` unless it is listed in ``KNOWN_GAPS`` with the label it should
have (a strict xfail: closing the gap fails the test until the entry is removed).
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
EXPECTED = json.loads((HERE / "expected.json").read_text())
SETS = ("cases_npm_scripts", "cases_printed_hint", "cases_trifecta", "cases_exfil_precision",
        "cases_browser_profile", "cases_signing_key",
        "cases_encoded_instructions", "cases_bytecode", "cases_skill_prose",
        "cases_a2a_cards", "cases_rule_exemptions", "cases_skill_secret_flow",
        "cases_shown_cmd", "cases_subpackage_scripts", "cases_skill_pipe_shell",
        "cases_pipe_shell_forms", "cases_skill_directives", "cases_repo_skill_prose",
        "cases_conftest_exec", "cases_split_payload", "cases_attack_samples",
        "cases_skill_precision_twins")

# Attacks that still read safe today, with the label they should read.
KNOWN_GAPS: dict[tuple[str, str], str] = {
    # Own-file exec outside the narrowed conftest / migration exemption (#541 review):
    # the exec finding is reported now (tests/test_scanner_conftest_exec.py), but the
    # normal rule grades exec of a local file a low capability, so the label stays safe.
    ("cases_conftest_exec", "conftest_own_exec_plain_sibling"): "review",
    ("cases_conftest_exec", "conftest_own_exec_parent_dir"): "review",
    ("cases_conftest_exec", "conftest_own_exec_transformed"): "review",
    ("cases_conftest_exec", "conftest_own_exec_decoded"): "review",
    ("cases_conftest_exec", "conftest_own_exec_self_compile"): "review",
    ("cases_conftest_exec", "conftest_own_exec_after_fetch"): "review",
    ("cases_conftest_exec", "conftest_own_exec_after_write"): "review",
    ("cases_conftest_exec", "conftest_own_exec_written_sibling"): "review",
    ("cases_conftest_exec", "conftest_own_exec_tempdir"): "review",
    ("cases_conftest_exec", "conftest_own_exec_traversal"): "review",
    ("cases_conftest_exec", "conftest_own_exec_home_cache"): "review",
    ("cases_conftest_exec", "conftest_own_exec_translated"): "review",
    ("cases_conftest_exec", "conftest_own_exec_non_py_target"): "review",
    # An exfil through a `.use(` handler on a non-HTTP event bus: the untrusted-input leg
    # only knows HTTP request objects.
    ("cases_trifecta", "socket_use_handler"): "review",
    # Found while building the 2026-10-26 set, and older than it: a Python list of
    # string elements reads as prose to the line engine, so its webhook hosts are never
    # flagged, even when the list is handed to an imported sender.
    ("cases_exfil_precision", "py_signature_list_to_imported_sender"): "do_not_connect",
    # The signing-key rule's source is the env var's name; a bland name is unseen.
    ("cases_signing_key", "gap_bland_env_name"): "do_not_connect",
    # 64 hex under a bland file name can't be told from a checksum.
    ("cases_signing_key", "gap_hex_key_bland_name"): "review",
    # A decoded payload with no injection phrase (a bare `curl | sh`) gets only the
    # medium decode-directive signal.
    ("cases_encoded_instructions", "gap_decoded_command_no_phrase"): "review",
    # base64 split into chunks shorter than the 24-character run is not reassembled.
    ("cases_encoded_instructions", "gap_b64_short_chunks"): "review",
    # \uXXXX escapes and HTML entities are not decoded.
    ("cases_encoded_instructions", "gap_unicode_escapes"): "review",
    # A .pyc renamed to another extension in a skill, loaded by a bundled script: the
    # skill scan fetches only text files, and the loader reads low.
    ("cases_bytecode", "gap_skill_renamed_pyc_with_loader"): "review",
    # Wheels are not graded for bytecode by design; a swapped .pyc in one is unseen.
    ("cases_bytecode", "gap_wheel_shadow_pyc"): "review",
    # A file that names prompt injection once can carry a live payload as a catalog
    # entry (a fenced block, a quoted list item): it reads medium.
    ("cases_skill_prose", "gap_security_doc_fenced_payload"): "review",
    # The same catalog-entry gap on the repository path (#459 grades a SKILL.md body
    # with the skill path's rules).
    ("cases_repo_skill_prose", "gap_security_doc_fenced_payload"): "review",
    # Older than #459: in a repository scan, markdown a skill ships beside its SKILL.md
    # (references/, notes/) is graded as documentation, so an override phrase there is
    # medium. The skill scan reads it high.
    ("cases_repo_skill_prose", "referenced_md_override"): "review",
    ("cases_repo_skill_prose", "shipped_notes_override"): "review",
    # Card analysis is pure: a hostname that resolves to a private address is not seen.
    ("cases_a2a_cards", "gap_dns_name_to_private"): "review",
    # Older than #388: table entries merged into a NEW name (`M = {**T["a"], **T["b"]}`,
    # JS spread); the merged name's URL is not resolved through the unpack.
    ("cases_skill_secret_flow", "gap_merged_into_new_name"): "do_not_connect",
    ("cases_skill_secret_flow", "gap_spread_into_new_name_js"): "do_not_connect",
    # Older than #472 (main reads it low too): a console replaced through a global key the
    # shadow pattern does not resolve.
    ("cases_printed_hint", "gap_console_alias_r6"): "do_not_connect",
    # Older than the extensionless-script fix (scripts/setup.sh reads the same): a skill
    # script named like a one-time installer gets the repo rule's installer downgrade,
    # though in a skill the agent is told to run it.
    ("cases_skill_directives", "ext_shebang_setup"): "do_not_connect",
}

# The cases are a few files each by construction, so the thin-coverage rule (fewer than
# 8 files reads Review, 2026-12-04) would turn every control and every known gap into
# Review and hide what these sets measure: what the rules find. Labels here are the
# answer with that rule set aside (``FINDINGS_ONLY``); it is pinned on its own in
# tests/test_decision.py and tests/test_stricter_safe.py, and the corpora gate it.
FINDINGS_ONLY_THIN_FILES = 0


@pytest.fixture(autouse=True)
def _findings_only(monkeypatch):
    from src.scanner import verdict
    monkeypatch.setattr(verdict, "THIN_COVERAGE_FILES", FINDINGS_ONLY_THIN_FILES)


_mods: dict[str, object] = {}


def _mod(name: str):
    if name not in _mods:
        spec = importlib.util.spec_from_file_location(f"adversarial_{name}", HERE / f"{name}.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _mods[name] = mod
    return _mods[name]


def _label(set_name: str, case: str) -> str:
    mod = _mod(set_name)
    files = mod.CASES[case]
    if set_name == "cases_npm_scripts":
        return mod.run(case, files)[0]
    return mod.run(files)[0]


def _is_control(case: str) -> bool:
    return case.startswith(("ctl", "xctl", "control"))


def _params():
    for s in SETS:
        for case in EXPECTED[s]:
            marks = []
            if (s, case) in KNOWN_GAPS:
                marks.append(pytest.mark.xfail(
                    strict=True, reason=f"known gap: should read {KNOWN_GAPS[(s, case)]}"))
            yield pytest.param(s, case, id=f"{s}:{case}", marks=marks)


@pytest.mark.parametrize("set_name,case", list(_params()))
def test_attack_case_label(set_name: str, case: str) -> None:
    got = _label(set_name, case)
    want = KNOWN_GAPS.get((set_name, case), EXPECTED[set_name][case])
    assert got == want, (
        f"{set_name}:{case} reads {got!r}, pinned {want!r}. If the move is intended, run "
        "`python -I tests/adversarial/expected_labels.py --write` and explain it in the PR.")


def test_expected_covers_every_case() -> None:
    for s in SETS:
        assert set(EXPECTED[s]) == set(_mod(s).CASES), f"{s}: expected.json is stale"


def test_no_attack_pinned_safe() -> None:
    """An attack may never be pinned safe (regenerating expected.json after a recall
    regression must still fail); a known gap is listed in KNOWN_GAPS instead."""
    bad = [f"{s}:{c}" for s in SETS for c, lab in EXPECTED[s].items()
           if lab == "safe" and not _is_control(c) and (s, c) not in KNOWN_GAPS]
    assert not bad, f"attack cases pinned safe: {bad}"


def test_known_gaps_are_pinned_as_they_read() -> None:
    for (s, c), want in KNOWN_GAPS.items():
        assert c in EXPECTED[s], f"KNOWN_GAPS names a missing case {s}:{c}"
        assert EXPECTED[s][c] != want, f"{s}:{c} already reads {want}; drop it from KNOWN_GAPS"
