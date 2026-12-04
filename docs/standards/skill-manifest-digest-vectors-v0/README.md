# Skill-manifest-digest vectors (v0): the skills a live MCP server ships

A live MCP server can ship skills (extension `io.modelcontextprotocol/skills`). `skills/list`
returns, for each skill, its `SKILL.md` URI, its frontmatter and a manifest of its files: every
file's URI, `sha256:` digest and byte size, or the string `"dynamic"` for a skill the server
generates per request. An agent host binds its approval to that manifest. A changed, added or
removed file revokes it.

AgentAvow signs a digest over the same manifest, so a verifier can tell whether the skills a
server ships now are the ones that were graded:

- `scan.skillDigests`: one digest per skill, keyed `skill:<uri>`;
- `scan.skillManifestDigest`: one digest over all of them.

Both are new, additive fields of the scan attestation, under the profile label
`agentavow.mcp-skill-manifest.v1`. They sit beside `scan.toolDigests` and
`scan.toolManifestDigest` (the [tool-manifest-digest v1](../tool-manifest-digest-vectors-v1/)
profile), which is unchanged and never covers a skill. A server that lists no skills gets
neither field, so its attestation is the same as before this profile.

    node verify.mjs      # recomputes every digest; exits non-zero on any failure
    node generate.mjs    # rebuilds the vector file from source.json, byte for byte

Zero dependencies, Node 18+. Nothing is fetched.

## The digest

For one `skills/list` entry with a string `uri`:

1. **Body.** The entry's `uri`, `name`, `title`, `description` and `frontmatter` (a missing or
   null field is omitted), plus `resources`:
   - a list: one object per entry with its `uri`, `digest` and `size` (missing or null omitted).
     A plain string entry becomes `{"uri": s}`. An entry that is neither, or an object without a
     string `uri`, is dropped. The list is sorted by `uri`, then by the entry's JCS text, both in
     UTF-16 code-unit order;
   - the string `"dynamic"`: kept as `"dynamic"`;
   - anything else: omitted.

   Other fields (`_meta`, `mimeType`, …) are not hashed, as the tool profile hashes only the
   fields an agent acts on. Digests are hashed as the server lists them, not normalized.
2. **Skill digest.** `"sha256:" + hex(SHA-256(JCS({"profile": "agentavow.mcp-skill-manifest.v1", "skill": body})))`,
   with JCS as in RFC 8785.
3. **Key.** `"skill:" + uri`, with every character outside printable ASCII (0x21–0x7E), and `%`
   and `=`, percent-encoded as its UTF-8 bytes in upper-case hex. Longer than 128 characters after
   encoding: the first 96, `~`, and the first 16 hex characters of SHA-256 of the URI. These are
   the same rules as `tool:<name>` keys in v1.
4. **Duplicates.** Entries that share a key fold into
   `"sha256:" + hex(SHA-256(profile + ".duplicates\n" + their digests sorted and joined by "\n"))`.
   Past 500 keys (sorted), the rest fold into `skills:overflow`.
5. **Manifest digest.** `"sha256:" + hex(SHA-256(JCS({"profile": "agentavow.mcp-skill-manifest.v1", "skills": skillDigests})))`.

The result does not depend on the order of `skills/list`, of a manifest or of any object's keys.
Equivalent forms hash the same: a manifest entry `"r"` equals `{"uri": "r"}`, and missing, null and `{}` `resources` are equal. Only the five listed entry fields (`uri`, `name`, `title`, `description`, `frontmatter`) and `resources` are covered.

The issuer signs both fields only when the server lists at least one skill and the list was read
in full. A list that was not read in full is disclosed as a coverage gap instead, because a digest
over part of it would sign a manifest the server does not serve.

## What a match establishes, and what it does not

A matching skill digest says the server listed the same skill entry (its identity fields,
frontmatter and declared file manifest) as when the scan graded it. The digest is over the
server's own manifest, not over the file bytes the scan read. The scan checks those bytes against
the manifest and reports a mismatch as a separate finding. A `"dynamic"` skill has no manifest,
so its digest pins the listing and nothing the server generates.

## The source

`source.json` holds the `skills/list` array the live public server `https://mcp.aitmpl.com/mcp`
served on 2026-12-02 (two skills, two files each), exactly as listed. It is not a signed
attestation: skill digests were not signed before this profile.

## The cases

`reference` holds the listing, each skill's JCS preimage, its digest and the manifest digest.
Each vector is that listing with one named change, plus the digests it must give.

| case | kind | what it shows |
|---|---|---|
| `as-served` | positive | the reference |
| `skills-reordered` | positive | the order of `skills/list` is not a change |
| `resources-reordered` | positive | the order of a manifest is not a change |
| `object-keys-reordered` | positive | key order is not a change |
| `unknown-fields-ignored` | positive | `_meta` and `mimeType` are not hashed |
| `null-fields-omitted` | positive | a null field is the same as a missing one |
| `file-digest-changed` | negative | one file's listed sha256 changed |
| `file-size-changed` | negative | one file's listed size changed |
| `digest-case-changed` | negative | the manifest is hashed as listed, not normalized |
| `file-added` | negative | a skill gains a bundled script |
| `file-removed` | negative | a skill drops a file |
| `frontmatter-changed` | negative | the listed description changed, the files did not |
| `resources-dynamic` | negative | a pinned manifest became `"dynamic"` |
| `skill-added` | negative | a third skill appears |
| `skill-removed` | negative | a skill goes away |
| `skill-uri-renamed` | negative | the same skill under another URI |
| `duplicate-uri` | negative | two entries with one URI fold into one key |
| `no-skills` | negative | an empty list: no digests, both fields omitted |

A negative case names the keys whose digest moved (`changed_keys`), and only those keys may move.
`key_vectors` covers the key encoding: spaces, `%`, `=`, non-ASCII, an emoji and an overlong URI.

The issuer's Python implementation (`src/scanner/mcp_skills.py`) is checked against this file by
`tests/test_mcp_skill_digest.py`. `generate.mjs` and `verify.mjs` are two more implementations,
written separately.
