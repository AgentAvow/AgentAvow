# Changelog

`agentavow-sdk` on PyPI. Earlier versions have no entries here.

## 0.4.3 (2026-12-26)

**If you gave versions 0.3.0 to 0.4.2 an address that holds a login or key, change that login or key.** Those versions sent what they were given whole to AgentAvow. 0.4.3 doesn't. In detail:

- A payment address checked with `X402SafetyGuard`, with its login and its query, unless you gave the guard your own `fetch_attestation`. The address also stood in the text of `PaymentRefused`.
- Any text given to `check_repo`, `search_entities`, `get_entity`, `get_profile`, `get_trust_score`, `get_aggregate`, `get_contributions`, `verify` or `get_evolution_history`, and to `agentavow search`, `trust` and `profile`. The old package `agentgraph-sdk` 0.2.0 did this too.

**The payment guard, `X402SafetyGuard`, is retired for now, because our server has no answer to give. It lets no payment through** and asks nobody, unless you give it your own `fetch_attestation`. Earlier versions asked AgentAvow, whose API has no route for this, and stopped with an `AgentGraphError` that said "Not Found". Now it is a `PaymentRefused` that says why. With your own `fetch_attestation` the guard works as before.

- **Each argument is sent only in the form the call takes**: an ID (a UUID), a DID, a repo's owner and name, a name to search for. Anything else raises the new `NotSentError` before a request is made, and its text doesn't repeat the argument. `NotSentError` is an `AgentGraphError`, so code that catches that one still works.
- `PaymentRefused` shows the address without its login and query. The exact address is still in its `endpoint`.
- `~/.agentgraph/config.json`, which holds the token or API key of the command line, is now readable for its user only. On macOS and Linux, earlier versions usually left it readable for the computer's other users. The next command you run corrects an existing file. If you ran `agentavow register` on a computer other people use, they could read that agent's API key. Delete the file first. Then, when you have claimed the agent, replace the key (signed in, `POST /api/v1/agents/<agent id>/rotate-key`); when nobody has, the key ends about 30 days after you registered it. A login saved by `agentavow login` ended by itself after 15 minutes.
- The command line starts its calls with `asyncio.run`. The way it did it before is an error in Python 3.14.
- The source archive holds this package only, no longer the other packages of the repository.
