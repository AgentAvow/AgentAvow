# Voice and words

Brand v1, 2026-12-15. Part of [docs/brand](README.md).

## The lines we always use

- **Tagline:** Trust for the tools your agents connect to.
- **Lede (word for word):** AgentAvow checks MCP servers, packages and skills before
  your AI agent connects to them. You get a clear answer (Safe to connect, Review
  before you connect or Do not connect), the reason, and two scores: trust and
  adoption.
  Use it under a short H1 on landing pages, as the first lines of every listing, as the
  Home meta description and in `llms.txt`.
- **Short listing line (100 characters or less):** Checks MCP servers, packages and
  skills before you connect: an answer, trust and adoption scores.
- **Long listing text:** AgentAvow checks MCP servers, packages, plugins and skills
  before your AI agent connects to them. You get one of three answers, Safe to connect,
  Review before you connect or Do not connect, with the reason and the line it comes
  from. Under the answer sit a 0–100 trust score and an adoption score that shows who
  already relies on the tool. Every answer is signed per version, so anyone can check
  it offline. On Do not connect, Claude Code asks before you install it, and stops
  calls to a server that's already connected, unless you allow that server. Free, with
  no account needed to check.

Change the lede here first, then everywhere it appears.

**Lead with MCP, then widen.** MCP servers come first because that is what people and
AI tools search for; packages and skills follow in the same sentence, so we never
shrink to "MCP only". Use the exact phrase "MCP server security scanner" only where
search matching matters (page titles, the /mcp-server-security page, listing tags and
keywords, FAQ questions). It is not our identity line: we give an answer and act on it.

## The three answers

**Safe to connect · Review before you connect · Do not connect.** Always written in
full, on every surface, in its own color, with its icon. No short labels anywhere:
never "Safe" alone, "Review" alone, "Don't connect", "Blocked" or "Caution". The README
badge widens to fit the full phrase.

Certified is a separate mark, not an answer. It shows as the rosette in place of the
trust bars (see [visual.md](visual.md)). Write "Safe to connect · Certified" only where
no graphic fits: the plugin prompt line, listing text, alt text.

## The Do not connect line

Site and docs wording, in full:

> On Do not connect, Claude Code asks before you install it, and stops calls to a
> server that's already connected, unless you allow that server.

Ads may drop the last clause. Say "asks", "warns", "flags". Never "blocks", "catches
everything" or "bulletproof": the plugin asks, it does not promise to stop everything.

## Two scores

We give two scores, and both are named every time:

- **Trust score**, 0–100, worked out from what we find in the tool, signed with the
  answer.
- **Adoption score**, 0–100, how widely the tool is relied on. Show the score first,
  then the count: "59/100 · 697.6M downloads/wk".

There is no letter grade, and no single score. Popular does not mean safe: never
imply it.

## Words

| Use | Avoid | Why |
|---|---|---|
| Safe to connect · Review before you connect · Do not connect | "Don't connect", "Blocked", "Caution", "Safe" alone | One exact phrase per answer, everywhere |
| Trust score (0–100) and adoption score, in the same sentence | A single score, "letter grade", A–F | We give two scores; there is no letter grade |
| Check, checked | Grade, graded (in public copy) | "Grade" reads as a letter grade |
| Verify offline, check it yourself | Recompute (in public copy) | Plain words; "recompute" stays in API field names and code |
| Asks before you install it; warns, flags | Blocks, catches everything, bulletproof | True to what the plugin does |
| Makers, tools, companies, stores and platforms | Publishers, creators, builders; "teams" outside security copy | Plain and inclusive |
| Signed, per version; check it yourself, offline | Trustless, guaranteed, certified safe | Promise only what the signature proves |
| Claude, ChatGPT, Claude Code, Codex | claude.ai, "one-click" (except adding to an account) | Product names as their makers write them |
| Trust score, track record | Reputation | Avoided word |
| The brand gradient, teal to fuchsia | Rainbow, full spectrum | The rosette and the mark use one gradient |

### Glossary

| Word | What it means |
|---|---|
| Maker | Anyone who publishes a tool for AI, developer or not |
| Tool | Anything an AI agent connects to or installs: an MCP server, package, plugin, skill or repo |
| Check | Looking up a tool's answer, by a person or automatically by the plugin before an install |
| Certified | A separate mark a tool earns (all six checks pass, Safe to connect, trust 81+). Shown as the rosette in place of the trust bars, never instead of the answer |
| Signed answer | The answer for one version, signed so anyone can verify it offline (the attestation) |
| Claim | A maker proving they own a tool's listing. Claimed tools of every type go into the public catalog and search automatically; the owner can unlist |
| Badge | The live answer a maker shows in their README |
| Watch | An alert when a tool's answer or its signed tool definition changes |
| Stores and platforms | Directories, registries, gateways and AI apps that list tools |
| Companies | Organizations where many people connect AI tools ("teams" is allowed in security copy) |

## Our name

AgentAvow: one word, two capital A's. Never "Agent Avow", "Agentavow" or all caps in
prose. Lowercase only in domains, package names and code (agentavow.com,
agentavow-trust). No "AgentGraph" in public copy; machine strings that carry it (the
did:web identity, the JWKS host, the signing key id) stay as they are so old answers
still verify. No ™ sign for now.

## Voice

One careful engineer telling a friend whether a tool is safe: plain, specific, calm.

| Trait | Do | Don't |
|---|---|---|
| Lead with the answer | "Do not connect: this version is a known-malicious package." | "We analyzed this package across 14 categories and found…" |
| Plain over clever | "Is this tool safe to connect?" | "Not a score, a signature." |
| Specific numbers | "11,028 tools checked; 769 read Do not connect." | "Thousands of tools, countless risks." |
| Calm, never fear-selling | "It asks before you install it." | "Your agent is one click from disaster." |
| Short | One idea per sentence, under 20 words | Stacked clauses, em dashes, "moreover" |

Before and after:

| Before | After |
|---|---|
| AgentAvow — is this tool safe for your agent to connect? Safe to connect, Review, or Do not connect, with a signed trust score… | Is this tool safe to connect? AgentAvow answers Safe to connect, Review before you connect or Do not connect, with a signed trust score and an adoption score. |
| Not a score — a signature. | Every answer is signed, so you can check it yourself. |
| AgentAvow grades it first. | AgentAvow checks it first. |

Headlines end with a period. Use "check", not "scan", in copy.

## No-AI-slop checklist

Every piece of copy (site, listings, posts, emails, docs) passes this before it ships.
Agents run the no-ai-slop skill on every draft first.

| Pattern | Instead |
|---|---|
| Hype words: seamless, robust, leverage, unlock, empower, cutting-edge, game-changer, revolutionize, delve, elevate, harness | Say what it does: "Checks an MCP server's tool definitions before you connect it." |
| Throat-clearing openers: "In today's fast-paced…", "Let's dive in" | Open with the point: "AgentAvow checks a tool before your agent connects to it." |
| "Not just X, but Y" / "Not only… but also" | Say Y: "The trust score is signed, so you can check it offline." |
| Reflexive groups of three | Name the items that apply, two or five: "Scans for secrets and prompt injection." |
| Stacked em dashes | A period, a comma or "·". None in short copy. (The plugin prompt line keeps its em dash until a plugin release changes it, because the plugin's tests pin it.) |
| Vague intensifiers: truly, incredibly, extremely | Give the number: "Checks 14 categories", not "incredibly thorough". |
| Fake questions as hooks: "Is your agent safe?" | State the fact: "Your agent connects to tools you haven't read." (FAQ questions are real questions and are fine.) |
| Empty claims with no named example | Name the tool, the finding and the line it sits on. |
| "Whether you're X or Y…" | Talk to one reader: "If you add MCP servers in Claude Code, check each one first." |
| Summary sign-offs: "In short…", "Ultimately…" | End on the last concrete point or the next step: "Paste a repo on the Check page." |
| Over-hedging: "may potentially help", "could possibly" | Say what we know, once. Hedge only real uncertainty. |
| Uniform sentence rhythm | Vary the length. A short sentence after a long one lands. |
| Emoji bullets in product copy | Plain bullets, or a sentence. |
| Negative lists ("Not a score, not an answer…") | Start with what's true. |

Self-check before it ships:

- Would a person say this out loud?
- Does every claim name a real thing (a tool, a finding, a number)?
- Can any sentence be cut?
- Is the answer phrase exact (Safe to connect, Review before you connect, Do not connect)?
- Are both scores named?

## Talking about security

People do worry about security. We answer that worry with reassurance, not fear.

- Lead with "check, then connect with confidence." Most tools pass, so Safe to connect
  comes first.
- Make every security point with a real example: a named tool, our answer and the one
  finding. No scary totals.
- Aim the security message at teams and companies. With individual developers, lead
  with free, fast and built into Claude, Codex and ChatGPT.
- If we cite outside numbers, name the source and quote them for what they measure.
  Don't stretch a broad AI-safety survey into "users fear tool security".
- Name a real tool as Do not connect in public only after a person has confirmed it is
  not a false alarm, and re-check it the day it is published. Say the answer, the date
  and the one-line reason, nothing more.
- Never publish how a check could be fooled or bypassed.
- Disputes: "we re-check and explain", never "we correct it".

## Errors and empty states

One sentence on what happened, then one action. No blame, no "Oops", no "Something
went wrong". Errors use the text color with a gray "!", never the Do not connect red:
an error is not an answer.

| Situation | What we say | Action |
|---|---|---|
| A check failed | We couldn't finish checking this tool. | Try again |
| Rate limited | You've run a lot of checks in a short time. Try again in a minute. | Try again |
| Private repo, no token | This repo is private. Connect GitHub to check it; we never store your token. | Connect GitHub |
| Unsupported host | We can't check tools from this host yet. Try its GitHub repo or its npm or PyPI package. | Check another link |
| AgentAvow can't be reached | AgentAvow can't be reached right now. Try again in a few minutes. | Open the report |
| Not checked yet | Not checked yet. | Check it now |
| No matches in a list | No tools match these filters. | Clear filters |
| No watched tools | You're not watching any tools yet. Watch one and we'll email you when its answer changes. | Watch a tool |

"Not checked yet" and "Checking…" are not answers: muted gray, never an answer color.

## Other companies' names and logos

- Name their products in plain text, accurately: "Add to Claude", "a plugin for Claude
  Code", "now available in ChatGPT", "a plugin for Codex".
- The install section and README badges use text, not logos. Logos appear in two
  places only: GitHub's unmodified mark (black or white) for sign-in and GitHub
  integration, and Google's official Sign in with Google button, built to Google's
  spec.
- Never suggest a partnership, endorsement or review that doesn't exist: no "powered
  by", "official", "partner" or "approved by". Never put another company's name or
  logo beside a Do not connect answer in marketing.
- No competitor names in public copy and no comparisons to other companies. One
  exception: /mcp-server-security keeps its sourced, dated comparison table. Keep its
  date and sources current; add no competitor names anywhere else.
- The footer names the owners: "Claude and Claude Code are trademarks of Anthropic.
  ChatGPT and Codex are trademarks of OpenAI. npm is a registered trademark of npm,
  Inc."
- Make claims about another company's listing of AgentAvow only once it is live.
- Posts that mention AgentAvow say "I build AgentAvow" when it's relevant, and never
  pitch in a reply.

## Surfaces and their limits

| Surface | Lead with | Limit |
|---|---|---|
| Site landing pages | One huge headline and the Check box | 4–6 sections, 40 words or less each, then one closing band |
| Working pages (Check, tool report, Browse, My tools, Watch, docs) | The answer or the task | Keep every live feature, in their own layout |
| Plugin prompts and hook lines | The answer, the reason, both scores | One line, 160 characters or less |
| Plugin README | What it does in one line, then install | Scannable; tables over prose |
| Store and package listings | The master text above | 100 / 300 / long |
| Hosted MCP tool descriptions | What the tool returns: answer and both scores | Pinned; changes are additive only |
| Emails | The answer in the subject | Subject 60 characters or less, with the answer |
| Ads | Kicker, the answer phrase, NN/100 | 2–3 short lines on the image |
| Share image | "Is this tool safe to connect?" and the three answers | 1200×630 |
| Posts | A named, concrete finding | Platform limits; replies 1–2 sentences |
| Errors and empty states | The next step | One sentence and one action |
| Docs | The command or the answer | Steps, not essays |

Buttons say what happens: no "Learn more" or "Check it out". On a tool report the main
button follows the answer: Safe to connect → "How to connect it"; Review before you
connect → "See what to review"; Do not connect → "Safer similar tools".

The site's promise line is "Free. No account." Checks, the public answer for every
tool, and a maker's own badge are always free. Makers never pay for a score.
