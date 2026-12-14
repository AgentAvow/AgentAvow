-- Read-only: claims verified with a GitHub token before the token path required write
-- (push or admin) access to the repo, and the package claims that may rest on them.
--
-- Part 1: verified repo claims with proof_method 'token'.
-- Part 2: verified npm / PyPI / crates claims proven by 'declared-repo' or 'provenance'
--   (both are granted because the same account holds a verified claim on the linked
--   GitHub repo) by an account that holds a token-proven claim. The linked repo is not
--   stored, so these are candidates to check by hand, not confirmed dependents.
--   'keyword' claims are listed too for the same accounts, for completeness, although
--   the keyword proof does not use a repo claim.
--
-- Nothing here changes data; revoking a claim is the owner's call.
--
-- On the prod host, for example:
--   docker compose -f docker-compose.prod.yml exec -T postgres \
--     psql -U agentgraph -d agentgraph < scripts/ops/token_claims_check.sql
BEGIN TRANSACTION READ ONLY;

-- Part 1
SELECT
    c.full_name,
    e.email,
    c.verified_at,
    c.surface,
    c.is_private
FROM repo_claims c
JOIN entities e ON e.id = c.entity_id
WHERE c.status = 'verified'
  AND c.proof_method = 'token'
ORDER BY c.verified_at;

-- Part 2
SELECT
    p.full_name,
    e.email,
    p.verified_at,
    p.proof_method,
    string_agg(t.full_name, ', ' ORDER BY t.full_name) AS token_claims_of_same_account
FROM repo_claims p
JOIN entities e ON e.id = p.entity_id
JOIN repo_claims t
  ON t.entity_id = p.entity_id
 AND t.status = 'verified'
 AND t.proof_method = 'token'
WHERE p.status = 'verified'
  AND p.surface IN ('npm', 'pypi', 'crates')
  AND p.proof_method IN ('declared-repo', 'provenance', 'keyword')
GROUP BY p.id, p.full_name, e.email, p.verified_at, p.proof_method
ORDER BY p.verified_at;

ROLLBACK;
