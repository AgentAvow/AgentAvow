#!/usr/bin/env bash
# AgentAvow Trust Scan — CI script
# Calls the public AgentAvow API and formats results as a PR comment.
set -euo pipefail

API_BASE="https://agentavow.com/api/v1/public/scan"
# Sent as the User-Agent on calls to agentavow.com, so these checks count as our own
# client ("agentavow-action/" in src/traffic_class.py) instead of anonymous curl.
# The Action is used at @main with no release tags; bump this when its behaviour changes.
ACTION_VERSION="1.0.1"
USER_AGENT="agentavow-action/${ACTION_VERSION}"
OWNER="${REPO_OWNER}"
REPO="${REPO_NAME}"
# fail_on: do_not_connect (default) | review | none — gate on the three-phrase decision.
FAIL_ON="${FAIL_ON:-do_not_connect}"
# Legacy: min_score + fail_on_findings still gate on the number when set explicitly.
# With fail_on_findings=true and no min_score, the floor is 51 (where the decision
# itself starts reading "Review before you connect"); the old default of 60 matched
# nothing else in the product.
MIN_SCORE="${MIN_SCORE:-}"
FAIL_ON_FINDINGS="${FAIL_ON_FINDINGS:-false}"
FAIL_ON_BEHAVIORAL="${FAIL_ON_BEHAVIORAL:-false}"
COMMENT_ON_PR="${COMMENT_ON_PR:-true}"
PR_NUMBER="${PR_NUMBER:-}"

# ---------------------------------------------------------------------------
# 1. Call the AgentAvow public scan API
# ---------------------------------------------------------------------------
echo "::group::AgentAvow Trust Scan"
echo "Scanning ${OWNER}/${REPO} ..."

# A repo the API hasn't checked recently answers 202 {"state":"checking","retry_after":N}
# while the scan runs. Wait and ask again (up to ~5 minutes) instead of failing the job.
CHECK_WAIT_MAX="${CHECK_WAIT_MAX:-300}"
WAITED=0
while :; do
  HTTP_CODE=$(curl -s -A "${USER_AGENT}" -o /tmp/ag_scan.json -w "%{http_code}" \
    "${API_BASE}/${OWNER}/${REPO}")
  [ "$HTTP_CODE" = "202" ] || break
  RETRY=$(jq -r '.retry_after // 15' /tmp/ag_scan.json 2>/dev/null || echo 15)
  case "$RETRY" in ''|*[!0-9]*) RETRY=15 ;; esac
  [ "$RETRY" -lt 5 ] && RETRY=5
  [ "$RETRY" -gt 30 ] && RETRY=30
  if [ $((WAITED + RETRY)) -gt "$CHECK_WAIT_MAX" ]; then
    echo "::error::AgentAvow is still checking ${OWNER}/${REPO} after ${WAITED}s; re-run this job in a few minutes"
    echo "::endgroup::"
    exit 1
  fi
  echo "AgentAvow is still checking ${OWNER}/${REPO}; asking again in ${RETRY}s ..."
  sleep "$RETRY"
  WAITED=$((WAITED + RETRY))
done

if [ "$HTTP_CODE" -ne 200 ]; then
  echo "::error::AgentAvow API returned HTTP ${HTTP_CODE}"
  cat /tmp/ag_scan.json 2>/dev/null || true
  echo "::endgroup::"
  exit 1
fi

# ---------------------------------------------------------------------------
# 2. Parse the JSON response
# ---------------------------------------------------------------------------
# The public scan API returns `trust_score`, `scan_result`, `category_scores` and a
# `findings` object with per-severity counts. The older names are kept as fallbacks.
# Every text in it is made one line of plain text first: line breaks, invisible characters
# and Markdown links and marks go, and it is cut at 400 characters. The rules are those of
# src/bridges/plain_text.py plus three for GitHub: ##[command], which a runner obeys
# anywhere in a line; character codes, because Markdown turns &#64; back into @; and @name,
# which gets one zero-width space after the @ so that it mentions nobody (an @ right after
# an ASCII letter or digit, as in an email address, mentions nobody anyway).
# If this step fails the job stops: the text as it came is never printed or posted.
if ! jq '
  def marks:
    gsub("(?<!<)<+(?=[a-zA-Z][a-zA-Z0-9+.-]{1,31}:|[\\w.+-]{1,64}@|/?[a-zA-Z][a-zA-Z0-9-]*(\\s[^<>]*)?/?>|/?[a-zA-Z][a-zA-Z0-9-]*\\s+[\\w:-]+\\s*=|!--)"; "")
    | gsub("`{3,}"; "`") | gsub("~{3,}"; "~")
    | gsub("(?<![^\\W_])(?<![/*])\\*{2,}(?=[^\\s*/])(?<t>[^*]+)(?<=[^\\s*/])\\*{2,}(?![^\\W_])(?![/*])"; .t)
    | gsub("(?<!\\w)__(?=[^\\s_])(?<t>[^\\s_]*\\s[^_]*)(?<=[^\\s_])__(?!\\w)"; .t)
    | gsub("\\]\\("; "] (") | gsub("##(?=(vso)?\\[)"; "## ")
    | gsub("&(?=(#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[a-zA-Z][a-zA-Z0-9]{1,31});)"; "& ")
    | sub("^((#{1,6}|>+|[-*+|]|[0-9]{1,9}[.)])\\s+)+"; "");
  def plain:
    .[0:1800] | gsub("\\s+"; " ") | gsub("[\\p{Cc}\\p{Cf}\\p{Co}\\p{Cn}\\x{34F}\\x{115F}\\x{1160}\\x{2800}\\x{3164}\\x{FFA0}\\x{FE00}-\\x{FE0E}\\x{E0100}-\\x{E01EF}]"; "")
    | gsub("\\s+"; " ") | sub("^ "; "") | sub(" $"; "")
    | reduce range(5) as $i (.; marks)
    | if length > 400 then .[0:399] + "…" else . end
    | gsub("(?<![a-zA-Z0-9])@(?=[a-zA-Z0-9])"; "@" + ([8203] | implode));
  walk(if type == "string" then plain else . end)
' /tmp/ag_scan.json > /tmp/ag_scan_plain.json 2>/dev/null; then
  rm -f /tmp/ag_scan_plain.json
  echo "::error::AgentAvow could not read the API's answer safely (jq failed); not posting a verdict"
  echo "::endgroup::"
  exit 1
fi
mv /tmp/ag_scan_plain.json /tmp/ag_scan.json
# A response with no score at all is an API problem, not a 0/100 verdict: stop.
SCORE=$(jq -r '.trust_score // .score // empty' /tmp/ag_scan.json)
if [ -z "${SCORE}" ] || [ "${SCORE}" = "null" ]; then
  echo "::error::AgentAvow API response carried no trust_score; not posting a verdict"
  head -c 600 /tmp/ag_scan.json 2>/dev/null || true
  echo "::endgroup::"
  exit 1
fi
# 0-100 trust tier word — the six API tiers (src/trust_tiers.py; floors 96/81/51/31/11).
# tests/test_trust_tiers.py checks these numbers against the Python table.
if   [ "${SCORE}" -ge 96 ]; then TIER="Verified"
elif [ "${SCORE}" -ge 81 ]; then TIER="Trusted"
elif [ "${SCORE}" -ge 51 ]; then TIER="Standard"
elif [ "${SCORE}" -ge 31 ]; then TIER="Minimal"
elif [ "${SCORE}" -ge 11 ]; then TIER="Restricted"
else TIER="Blocked"; fi
# The three headline phrases (src/trust_tiers.py DECISIONS; pinned by
# tests/test_trust_tiers.py). Every line this script prints leads with one of them.
PHRASE_SAFE="Safe to connect"
PHRASE_REVIEW="Review before you connect"
PHRASE_DO_NOT_CONNECT="Do not connect"
# The answer to gate on: `effective_decision` (the worse of the repo's own answer and
# its skill collection's, PR #560) when present, else the API's decision
# (src/scanner/verdict.decide); an older response without either falls back to the
# same rule over the counts it does carry.
DECISION=$(jq -r '
  .effective_decision //
  .decision //
  (if (.findings.critical // 0) > 0 then "do_not_connect"
   elif (.findings.high // 0) > 0 then "review"
   elif (.trust_score // 0) < 51 then "review"
   else "safe" end)
' /tmp/ag_scan.json)
DECISION_REASON=$(jq -r '.effective_reason // .decision_reason // ""' /tmp/ag_scan.json)
DECISION_FINAL=$(jq -r 'if .decision_final == false then "false" else "true" end' /tmp/ag_scan.json)
# The Certified MARK (eligible AND Safe AND final AND score >= 81 AND not thin), never the
# raw provenance gate; an older response without the field shows no mark (fail closed).
CERTIFIED=$(jq -r 'if .certified_mark == true and ((.effective_decision // .decision) == (.decision // .effective_decision)) then "true" else "false" end' /tmp/ag_scan.json)
case "${DECISION}" in
  safe) PHRASE="${PHRASE_SAFE}" ;;
  do_not_connect) PHRASE="${PHRASE_DO_NOT_CONNECT}" ;;
  *) DECISION="review"; PHRASE="${PHRASE_REVIEW}" ;;
esac
HEADLINE="${PHRASE}"
if [ "${CERTIFIED}" = "true" ]; then HEADLINE="${HEADLINE} · Certified"; fi
# A skill collection whose answer is worse than the repo's (PR #560): the effective
# answer is the skill's, with its own reason and score. The trust score and tier below
# stay the repository's, so they are printed under "The repository itself", never as
# if they belonged to the skill's answer.
SKILL_LED=$(jq -r 'if (.effective_decision // null) != null and .decision != null
  and .effective_decision != .decision then "true" else "false" end' /tmp/ag_scan.json)
if [ "${SKILL_LED}" = "true" ]; then
  SKILL_SCORE=$(jq -r '.skill_collection.trust_score // empty' /tmp/ag_scan.json)
  SKILL_URL=$(jq -r '.skill_collection.report_url // empty' /tmp/ag_scan.json)
  case "$(jq -r '.decision' /tmp/ag_scan.json)" in
    safe) REPO_PHRASE="${PHRASE_SAFE}" ;;
    do_not_connect) REPO_PHRASE="${PHRASE_DO_NOT_CONNECT}" ;;
    *) REPO_PHRASE="${PHRASE_REVIEW}" ;;
  esac
  REPO_REASON=$(jq -r '.decision_reason // ""' /tmp/ag_scan.json)
  SKILL_NOTE="its skills' answer${SKILL_SCORE:+, trust score ${SKILL_SCORE}/100}${SKILL_URL:+: ${SKILL_URL}}"
  REPO_LINE="The repository itself: ${REPO_PHRASE}${REPO_REASON:+ — ${REPO_REASON}}"
fi
# One-line summary: the API's own if present, else derived from the scan result.
SUMMARY=$(jq -r '
  .summary //
  (if .deprecation then "Deprecated upstream — do not adopt for new work"
   elif .scan_result == "clean" then "Clean — no blocking findings"
   elif .scan_result then "Scan result: \(.scan_result)"
   else "See the full report" end)
' /tmp/ag_scan.json)

# Category scores — build a markdown table (snake_case keys shown as words)
CATEGORIES=$(jq -r '
  (.category_scores // .categories // {}) | to_entries[]
  | "| \(.key | gsub("_"; " ")) | \(.value) |"
' /tmp/ag_scan.json)

# Findings counts. The API reports critical/high/medium and a total; "low" is what is
# left of the total once the three named severities are taken out.
CRITICAL=$(jq -r '.findings.critical // 0' /tmp/ag_scan.json)
HIGH=$(jq -r '.findings.high // 0' /tmp/ag_scan.json)
MEDIUM=$(jq -r '.findings.medium // 0' /tmp/ag_scan.json)
LOW=$(jq -r '
  .findings.low //
  ([(.findings.total // 0) - (.findings.critical // 0) - (.findings.high // 0)
    - (.findings.medium // 0), 0] | max)
' /tmp/ag_scan.json)

REPORT_URL="https://agentavow.com/check/${OWNER}/${REPO}"
# With an owner called like a registry, the short address can also mean a package.
case "$(printf '%s' "$OWNER" | tr '[:upper:]' '[:lower:]')" in
  npm|pypi|crates|docker|huggingface|mcp|a2a|skill|package|wallet)
    BADGE_URL="${API_BASE}/repo/${OWNER}/${REPO}/badge" ;;
  *) BADGE_URL="${API_BASE}/${OWNER}/${REPO}/badge" ;;
esac

# Behavioral sandbox tier (present when the repo maps to an npm/PyPI/docker package
# the sandbox has exercised; absent otherwise). Kept SEPARATE from the signed score.
B_RAN=$(jq -r '.behavioral.ran // false' /tmp/ag_scan.json)
B_PENDING=$(jq -r '.behavioral.pending // false' /tmp/ag_scan.json)
B_SEVERE=0
SANDBOX_LINE=""
if [ "${B_RAN}" = "true" ]; then
  B_PLAN=$(jq -r '.behavioral.plan // "install"' /tmp/ag_scan.json)
  B_TOOLS=$(jq -r '[.behavioral.exercise.calls[]?.tool] | unique | length' /tmp/ag_scan.json)
  B_FINDINGS=$(jq -r '[.behavioral.findings[]?] | length' /tmp/ag_scan.json)
  B_SEVERE=$(jq -r '[.behavioral.findings[]? | select(.severity == "high" or .severity == "critical")] | length' /tmp/ag_scan.json)
  B_HOSTS=$(jq -r '[.behavioral.unexpected_egress[]?] | join(", ")' /tmp/ag_scan.json)
  B_HOSTS_N=$(jq -r '[.behavioral.unexpected_egress[]?] | length' /tmp/ag_scan.json)
  B_STARTED=$(jq -r '.behavioral.exercise.launch_ok // false' /tmp/ag_scan.json)
  B_REASON=$(jq -r '.behavioral.grade_summary.start_reason // ""' /tmp/ag_scan.json | tr '_' ' ')
  B_LEAK=$(jq -r '[.behavioral.canary_exfil[]?] | length' /tmp/ag_scan.json)
  B_DELTA=$(jq -r 'if (.behavioral_score_effect.applied // false) then (.behavioral_score_effect.delta | tostring) else "" end' /tmp/ag_scan.json)
  if [ "${B_STARTED}" = "true" ]; then
    SANDBOX_LINE="Sandbox (gVisor, signed): called ${B_TOOLS} tool(s), ${B_FINDINGS} behavioral finding(s)"
  elif [ -n "${B_REASON}" ] && [ "${B_REASON}" != "not applicable" ] && [ "${B_REASON}" != "started" ]; then
    SANDBOX_LINE="Sandbox (gVisor, signed): installed; server not started (${B_REASON}) — not a finding; ${B_FINDINGS} behavioral finding(s)"
  else
    SANDBOX_LINE="Sandbox (gVisor, signed): plan ${B_PLAN}, ${B_TOOLS} tool(s) exercised, ${B_FINDINGS} behavioral finding(s)"
  fi
  if [ "${B_LEAK}" -gt 0 ]; then
    SANDBOX_LINE="${SANDBOX_LINE}, CANARY CREDENTIAL LEAKED"
  fi
  if [ "${B_HOSTS_N}" -gt 0 ]; then
    SANDBOX_LINE="${SANDBOX_LINE}, unexpected egress: ${B_HOSTS}"
  else
    SANDBOX_LINE="${SANDBOX_LINE}, no unexpected egress"
  fi
  if [ -n "${B_DELTA}" ]; then
    case "${B_DELTA}" in -*) ;; *) B_DELTA="+${B_DELTA}" ;; esac
    SANDBOX_LINE="${SANDBOX_LINE}; trust score ${B_DELTA} from the sandbox"
  fi
elif [ "${B_PENDING}" = "true" ]; then
  SANDBOX_LINE="Sandbox: running now — the observed behavior (and its effect on the score) appears on the next scan"
fi

echo "${HEADLINE}${DECISION_REASON:+ — ${DECISION_REASON}}"
if [ "${SKILL_LED}" = "true" ]; then
  echo "(${SKILL_NOTE})"
  echo "${REPO_LINE}"
  echo "Repository trust score: ${SCORE}/100 (tier: ${TIER})"
else
  echo "Trust score: ${SCORE}/100 (tier: ${TIER})"
fi
echo "Findings: ${CRITICAL} critical, ${HIGH} high, ${MEDIUM} medium, ${LOW} low"
if [ -n "${SANDBOX_LINE}" ]; then
  echo "${SANDBOX_LINE}"
fi
echo "::endgroup::"

SCORE_LABEL="Trust score"
SKILL_LED_BLOCK=""
if [ "${SKILL_LED}" = "true" ]; then
  SCORE_LABEL="Repository trust score"
  SKILL_LED_BLOCK="(${SKILL_NOTE})

**${REPO_LINE}**
"
fi

# ---------------------------------------------------------------------------
# 3. Build the PR comment body
# ---------------------------------------------------------------------------
COMMENT_BODY="## AgentAvow Trust Scan

### ${HEADLINE}
${DECISION_REASON:+${DECISION_REASON}
}${SKILL_LED_BLOCK}**${SCORE_LABEL} ${SCORE}/100** — ${SUMMARY}

![AgentAvow: the answer, the trust score and the adoption score](${BADGE_URL})

The badge shows both scores. Adoption is how widely the tool is relied on (stars or downloads); it never changes the answer.

| Category | Score |
|----------|-------|
${CATEGORIES}

**Findings:** ${CRITICAL} critical, ${HIGH} high, ${MEDIUM} medium, ${LOW} low
${SANDBOX_LINE:+
**${SANDBOX_LINE}**
}
[View full report](${REPORT_URL}) | [Add badge to README](${BADGE_URL})

> *This is a code security scan score. [Full composite trust score](${REPORT_URL}) (including identity verification and external signals) is available on AgentAvow.*"

# ---------------------------------------------------------------------------
# 4. Post comment on PR (if enabled and this is a PR event)
# ---------------------------------------------------------------------------
if [ "${COMMENT_ON_PR}" = "true" ] && [ -n "${PR_NUMBER}" ]; then
  echo "Posting comment on PR #${PR_NUMBER} ..."

  # Delete any previous AgentAvow comment to avoid clutter
  PREVIOUS_COMMENT_ID=$(curl -s \
    -H "Authorization: token ${GITHUB_TOKEN}" \
    -H "Accept: application/vnd.github.v3+json" \
    "https://api.github.com/repos/${GITHUB_REPOSITORY}/issues/${PR_NUMBER}/comments" \
    | jq -r '.[] | select(.body | startswith("## AgentAvow Trust Scan")) | .id' \
    | head -1)

  if [ -n "${PREVIOUS_COMMENT_ID}" ] && [ "${PREVIOUS_COMMENT_ID}" != "null" ]; then
    curl -s -X DELETE \
      -H "Authorization: token ${GITHUB_TOKEN}" \
      -H "Accept: application/vnd.github.v3+json" \
      "https://api.github.com/repos/${GITHUB_REPOSITORY}/issues/comments/${PREVIOUS_COMMENT_ID}" \
      > /dev/null
    echo "Deleted previous scan comment (${PREVIOUS_COMMENT_ID})"
  fi

  # Post fresh comment
  PAYLOAD=$(jq -n --arg body "${COMMENT_BODY}" '{"body": $body}')
  curl -s -X POST \
    -H "Authorization: token ${GITHUB_TOKEN}" \
    -H "Accept: application/vnd.github.v3+json" \
    "https://api.github.com/repos/${GITHUB_REPOSITORY}/issues/${PR_NUMBER}/comments" \
    -d "${PAYLOAD}" > /dev/null

  echo "Comment posted."
else
  echo "Skipping PR comment (comment_on_pr=${COMMENT_ON_PR}, PR_NUMBER=${PR_NUMBER})"
fi

# ---------------------------------------------------------------------------
# 5. Write GitHub Actions job summary
# ---------------------------------------------------------------------------
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  echo "${COMMENT_BODY}" >> "${GITHUB_STEP_SUMMARY}"
fi

# ---------------------------------------------------------------------------
# 6. Gate on the decision (fail_on), then the legacy score floor (min_score)
# ---------------------------------------------------------------------------
# In an ::error:: line a runner reads %0A as a line break, so a % there is sent as %25.
case "${FAIL_ON}" in
  do_not_connect)
    if [ "${DECISION}" = "do_not_connect" ]; then
      echo "::error::AgentAvow: ${HEADLINE}${DECISION_REASON:+ — ${DECISION_REASON//\%/%25}}"
      exit 1
    fi ;;
  review)
    if [ "${DECISION}" = "do_not_connect" ] || [ "${DECISION}" = "review" ]; then
      echo "::error::AgentAvow: ${HEADLINE}${DECISION_REASON:+ — ${DECISION_REASON//\%/%25}}"
      exit 1
    fi ;;
  none|"") ;;
  *) echo "::warning::Unknown fail_on '${FAIL_ON}' (use do_not_connect, review or none); not gating" ;;
esac
if [ "${DECISION_FINAL}" = "false" ]; then
  echo "::notice::The sandbox is still running; this decision may move to ${PHRASE_REVIEW} when it lands."
fi

if [ "${FAIL_ON_FINDINGS}" = "true" ] && [ "${SCORE}" -lt "${MIN_SCORE:-51}" ]; then
  echo "::error::Trust score ${SCORE} is below minimum threshold ${MIN_SCORE:-51} (legacy min_score gate)"
  exit 1
fi

# 7. Fail on a high/critical BEHAVIORAL finding (sandbox tier) when opted in.
#    A pending or absent sandbox run never fails the step.
if [ "${FAIL_ON_BEHAVIORAL}" = "true" ] && [ "${B_SEVERE}" -gt 0 ]; then
  echo "::error::Sandbox observed ${B_SEVERE} high/critical behavioral finding(s)"
  exit 1
fi

if [ "${SKILL_LED}" = "true" ]; then
  echo "AgentAvow Trust Scan complete. ${HEADLINE} (its skills) · repository ${SCORE}/100"
else
  echo "AgentAvow Trust Scan complete. ${HEADLINE} · ${SCORE}/100"
fi
