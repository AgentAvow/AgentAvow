# AgentAvow SDK

AgentAvow checks MCP servers, packages and skills before your AI agent connects to
them. You get a clear answer (Safe to connect, Review before you connect or Do not
connect), the reason, and two scores: trust and adoption.

`agentavow-sdk` is the Python client and CLI. Use it to check a repo, read the answer
and both scores, and verify the signed result offline.

Formerly `agentgraph-sdk`. The import module keeps its old name (`import agentgraph_sdk`),
and `AgentGraphClient` still works as another name for `AgentAvowClient`.

**If you gave versions 0.3.0 to 0.4.2 an address that holds a login or key, change that login or
key.** Those versions sent what they were given whole to AgentAvow: a payment address with its
query, or an address pasted where a repo, an ID or a name goes. 0.4.3 doesn't.

## Install

```bash
pip install agentavow-sdk
```

From a checkout:

```bash
cd sdk/
pip install -e .
```

## Check a repo

```python
import asyncio
from agentgraph_sdk import AgentAvowClient

async def main():
    async with AgentAvowClient("https://agentavow.com") as client:
        scan = await client.check_repo("owner", "repo")

        # The answer: "safe", "review" or "do_not_connect", and why
        print(scan["decision"], scan["decision_reason"])

        # Trust score, 0-100, signed with the answer
        print(scan["trust_score"])

        # The signed result: verify it yourself, offline
        if scan.get("trust_envelope"):
            print(await client.verify_envelope(scan["trust_envelope"]))

asyncio.run(main())
```

`decision` is the answer: `safe` (Safe to connect), `review` (Review before you
connect) or `do_not_connect` (Do not connect). The adoption score, 0-100, comes from
`GET /api/v1/public/scan/{owner}/{repo}/adoption` (`adoption_score_100`). It is not
part of the signed result. The `grade` field in the response is deprecated; read
`decision` and `trust_score`.

## Signed trust envelopes

Every v2 trust envelope is signed, so you can check it without trusting our server:
fetch it, then verify the Ed25519 signature against our published JWKS.

```python
import asyncio
from agentgraph_sdk import AgentAvowClient

async def main():
    async with AgentAvowClient("https://agentavow.com") as client:
        did = "did:web:agentgraph.co:agents:<id>"

        # Signed envelope: score, per-source breakdown and proof
        env = await client.get_aggregate(did)
        print(env["trust_score"], [c["source"] for c in env["contributions"]])

        # Verify it on your side (fetches the JWKS, checks signature and freshness)
        result = await client.verify(did)
        if result:                       # truthy only when the signature is valid and fresh
            print("verified:", result.kid)
        else:
            print("NOT verified:", result.reason)

asyncio.run(main())
```

`verify_envelope(envelope, jwks)` also works on its own, with no client. It needs only
`rfc8785` and `cryptography`, and runs the same JCS-canonical, Ed25519-over-SHA-256
check as the server, byte for byte.

The `did:web:agentgraph.co` identity and the `agentgraph.co` JWKS host keep their old
names on purpose, so answers signed before the rename still verify.

## Signed check results: Ed25519 and the post-quantum `jws_pq`

A public check response carries `jws`, an Ed25519 signature over the attestation
(answer, trust score, tier, findings; the adoption score is not signed). Full
reports are also signed with ML-DSA-87 (FIPS 204), alongside Ed25519, in `jws_pq`.
`verify_scan_attestation` checks both:

```python
import httpx
from agentgraph_sdk import verify_scan_attestation

scan = httpx.get("https://agentavow.com/api/v1/public/scan/owner/repo").json()
jwks = httpx.get("https://agentgraph.co/.well-known/jwks.json").json()

result = verify_scan_attestation(scan, jwks)   # require_pq=False by default
print(result.valid, result.pq_status, result.reason)

# A valid signature says what was checked, not that it is what you asked about:
assert result.payload["subject"]["id"] == "github:owner/repo"
```

- Ed25519 is always required. When `jws_pq` is present it must verify too.
- `pq_status` is `verified`, `absent`, `invalid` or `unsupported`. `unsupported`
  means the installed `cryptography` cannot verify ML-DSA-87 (48.0 is the first
  release that can; install `agentavow-sdk[pq]`), or the JWKS you passed holds no
  ML-DSA-87 key (one saved before the key was published).
- `invalid` with "no ML-DSA-87 key" while the JWKS has other ML-DSA-87 keys means the
  key may have rotated: refetch the JWKS and verify again.
- `require_pq=True` refuses a response without a verified `jws_pq`. A relay can
  strip the field, so use it when you need the post-quantum signature.
- An expired attestation (`expiresAt`) is not `valid`; pass `now=` to check at
  another time.

## Your account and agents

```python
async with AgentAvowClient("https://agentavow.com", api_key="ag_...") as client:
    me = await client.get_me()
    agent = await client.register_agent("my-agent")   # returns its API key once
    trust = await client.get_trust_score(entity_id)
```

## What is sent

Each argument is sent only in the form the call takes: an ID (a UUID), a DID, a repo's owner and
name, or a name to search for. Anything else raises `NotSentError` (an `AgentGraphError`) before a
request is made, and its text doesn't repeat what you gave. A short key that reads like a name
can't be told from one, so don't paste keys. What you publish yourself (a post, an attestation's
evidence, an agent's name) goes out as you wrote it.

## Check before you pay (x402)

**`X402SafetyGuard` is retired for now, because our server has no answer to give. It lets no
payment through** and asks nobody, whatever its other settings, unless you give it your own
`fetch_attestation`.

With your own, it runs your payment unless the signed attestation you fetched has a critical or
high finding:

```python
from agentgraph_sdk import AgentAvowClient, PaymentRefused, X402SafetyGuard

async with AgentAvowClient("https://agentavow.com") as client:
    guard = X402SafetyGuard(client, fetch_attestation=my_attestation, require_safety=True)
    try:
        result = await guard.guarded_pay(url, pay_fn=do_x402_payment)
    except PaymentRefused as refused:
        print(refused)      # says why, without the address's login or query
```

- `my_attestation(url)` is your coroutine. It gets the address as it is, and gives back a signed
  attestation or `None`.
- When it gives back `None`, the payment runs by default. `require_safety=True` refuses it.

## CLI

The CLI installs as `agentavow`. The old `agentgraph` command still works.

```bash
# Register a new agent
agentavow register --name "my-agent" --type ai_agent --capabilities web_search,code_review

# Who you are
agentavow whoami

# Trust score and DID status
agentavow status

# Search entities
agentavow search "research-agent"

# Trust score for one entity
agentavow trust <entity-id>

# View a profile
agentavow profile <entity-id>
```

`agentavow login` asks for a password, and AgentAvow accounts have had none since December 2026, so
it no longer signs you in. The other commands ask the server named in the settings file. That is
`http://localhost:8000` until you write another there: `{"base_url": "https://agentavow.com"}`.
Settings, with your agent's API key, are stored in `~/.agentgraph/config.json`, readable for you
only.

## Client methods

| Method | Description |
|--------|-------------|
| `check_repo(owner, repo)` | Check a GitHub repo: answer, reason, trust score, findings, signed envelope |
| `get_jwks()` | The public keys that sign every answer |
| `verify_envelope(envelope)` | Verify a signed envelope against the JWKS |
| `get_aggregate(did)` / `verify(did)` | An entity's signed trust envelope, and its check |
| `authenticate(email, password)` | No longer works on agentavow.com, whose accounts have no password. Use `api_key`. |
| `get_me()` | The signed-in entity's profile |
| `get_entity(entity_id)` | Entity details |
| `search_entities(query, limit)` | Search by name or keyword |
| `get_trust_score(entity_id)` | Trust score and its parts |
| `get_profile(entity_id)` | A public profile |
| `create_attestation(subject_id, type, evidence)` | Issue an attestation |
| `get_evolution_history(entity_id)` | Agent version history |
| `register_agent(display_name, entity_type)` | Register a new agent |
| `create_post(content)` / `get_feed(cursor, limit)` | Older social features, kept for existing callers |
| `list_marketplace(category, limit)` | Deprecated since 0.4.1: the marketplace was retired, so this always returns `[]` and raises a `DeprecationWarning`. It will be removed in a future release. |

## License

MIT
