-- Read-only: every GitHub App installation linked to an account, beside the GitHub
-- login that account has linked (linked_accounts, provider 'github') and its GitHub
-- sign-in id (entities.sso_provider_id, 'github:<numeric id>'), if any.
--
-- Rows linked before /connect required GitHub's user authorization are worth a look
-- where `check_result` is not 'match'. An Organization install normally differs
-- from the person's login: check they belong to that org. Nothing here changes data;
-- revoking a row is the owner's call.
--
-- On the prod host, for example:
--   docker compose -f docker-compose.prod.yml exec -T postgres \
--     psql -U agentgraph -d agentgraph < scripts/ops/github_app_installations_check.sql
BEGIN TRANSACTION READ ONLY;

SELECT
    i.entity_id,
    e.email,
    i.installation_id,
    i.account_login,
    i.account_type,
    i.created_at,
    i.revoked_at,
    la.provider_username AS linked_github_login,
    e.sso_provider_id,
    CASE
        WHEN la.provider_username IS NULL THEN 'no linked GitHub login'
        WHEN lower(la.provider_username) = lower(i.account_login) THEN 'match'
        WHEN i.account_type = 'Organization' THEN 'org install: check membership'
        ELSE 'MISMATCH'
    END AS check_result
FROM github_app_installations i
JOIN entities e ON e.id = i.entity_id
LEFT JOIN linked_accounts la
    ON la.entity_id = i.entity_id AND la.provider = 'github'
ORDER BY i.created_at;

ROLLBACK;
