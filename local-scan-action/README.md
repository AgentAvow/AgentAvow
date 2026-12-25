# AgentAvow Local Scan: GitHub Action

Check your checked-out code with AgentAvow **inside your own CI runner**.

- **Private repos work.** The check runs on the code already checked out in the runner. Nothing is sent to AgentAvow, and no token is handed to us.
- **AgentAvow's own scanner.** It runs the published scanner image, `ghcr.io/agentavow/scanner`, over the git-tracked files. The image holds the scanner as it was when the image was published; the hosted check can have newer rules, so its answer can differ. The image costs nothing to run, but the scanner isn't open source and its current code isn't in this repository.
- **Linux runners.** The image runs under Docker, so use a Linux runner (`ubuntu-latest` has Docker). macOS and Windows runners are not supported.
- **Actionable output.** Emits SARIF (inline PR annotations via code scanning) and a JSON findings file, and can fail the build on the answer (`fail-on: do_not_connect` or `fail-on: review`) or on a finding severity (`critical | high | medium`).

> A local or CI check shows the findings. It does **not** produce a signed attestation, because that needs AgentAvow's key. For an attestation anyone can verify, use the hosted check or the REST API on top.

## Usage

```yaml
name: agent-safety
on: [pull_request]

permissions:
  contents: read
  security-events: write   # only needed for upload-sarif

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: AgentAvow/AgentAvow/local-scan-action@main
        with:
          path: .
          fail-on: "do_not_connect"  # fail on "Do not connect" (or: review, high, critical)
```

## Inputs

| Input | Default | Description |
|-------|---------|-------------|
| `path` | `.` | Directory to scan. |
| `min-score` | `""` | Fail if the trust score is below this (0–100). Empty = no score gate. |
| `fail-on` | `""` | Fail on the answer `do_not_connect` (Do not connect) or `review` (Review before you connect, or worse); or on any finding at/above `critical`/`high`/`medium`. |
| `upload-sarif` | `true` | Upload `results.sarif` to GitHub code scanning. |
| `ref` | `0.1` | AgentAvow scanner version: a tag of the `ghcr.io/agentavow/scanner` image. |

## Outputs

| Output | Description |
|--------|-------------|
| `decision` | The headline answer: `safe` (Safe to connect), `review` (Review before you connect) or `do_not_connect` (Do not connect). |
| `decision-reason` | The one condition behind it, e.g. `one high finding: os.system / os.popen (Python)`. |
| `trust-score` | The computed 0–100 score (evidence under the answer). |
| `tier` | Detail under the answer: Verified / Trusted / Standard / Minimal / Restricted / Blocked (floors 96 / 81 / 51 / 31 / 11 / 0). |

## Same thing locally (inner loop)

```bash
docker run --rm -v "$PWD:/src" ghcr.io/agentavow/scanner:0.1 \
  agentavow scan . --fail-on do_not_connect --sarif out.sarif --json out.json
```
