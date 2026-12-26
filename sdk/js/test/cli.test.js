// Tests for the CLI (src/cli.js). No network: the API is a fake `fetch`.

import { test } from 'node:test';
import assert from 'node:assert/strict';

const cli = await import('../src/cli.js');
const API = 'https://agentavow.test/api/v1';

const json = (status, body, headers = {}) => new Response(JSON.stringify(body), {
  status, headers: { 'content-type': 'application/json', ...headers },
});

const SCAN = {
  repo: 'owner/repo',
  trust_score: 82,
  trust_tier: 'standard',
  decision: 'review',
  decision_final: true,
  decision_reason: 'one high finding in its code: execSync',
  certified_mark: false,
  findings: {
    critical: 0, high: 1, medium: 0, total: 3,
    items: [
      { category: 'fs_access', name: 'File write', severity: 'low', file_path: 'a.py', line_number: 1, kind: 'capability' },
      { category: 'code_exec', name: 'execSync', severity: 'high', file_path: 'src/x.js', line_number: 12, kind: 'defect', shipped: true },
    ],
  },
  jws: 'a.b.c',
  jwks_url: 'https://agentgraph.co/.well-known/jwks.json',
};
const ADOPTION = { adoption_score_100: 55, headline: { count: 92800, unit: 'stars' } };

/** Run the CLI against a fake API. `scan` is the scan response (or a function of
 *  the call number); returns { code, out, err, calls, slept }. */
async function run(argv, { scan = () => json(200, SCAN), adoption = () => json(200, ADOPTION) } = {}) {
  const calls = [];
  const out = [];
  const err = [];
  const slept = [];
  let n = 0;
  const fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    if (String(url).includes('/public/scan/adoption?')) return adoption();
    return typeof scan === 'function' ? scan(n++) : scan;
  };
  const code = await cli.main(argv, {
    fetch, out: (s) => out.push(s), err: (s) => err.push(s),
    sleep: async (ms) => { slept.push(ms); }, env: { AGENTAVOW_API: API },
  });
  return { code, out: out.join('\n'), err: err.join('\n'), calls, slept };
}

test('scan leads with the answer, then both scores, the top finding and the report', async () => {
  const r = await run(['scan', 'owner/repo']);
  assert.equal(r.code, 0);
  const lines = r.out.split('\n').filter(Boolean).map((l) => l.trim());
  assert.equal(lines[0], 'owner/repo');
  assert.equal(lines[1], 'Review before you connect: one high finding in its code: execSync');
  assert.match(lines[2], /^Trust score\s+82\/100$/);
  assert.match(lines[3], /^Adoption score\s+55\/100 \(92\.8K stars\)$/);
  assert.match(lines[4], /^Top finding\s+high: execSync, src\/x\.js:12$/);
  assert.match(r.out, /Report\s+https:\/\/agentavow\.com\/check\/owner\/repo/);
  assert.doesNotMatch(r.out, /undefined|letter grade|reputation|blocks/i);
  assert.equal(r.calls.filter((c) => c.url === `${API}/public/scan/owner/repo`).length, 1);
  assert.ok(r.calls.some((c) => c.url === `${API}/public/scan/adoption?surface=github&owner=owner&repo=repo`));
  assert.match(r.calls[0].init.headers['user-agent'], /^agentavow-trust-cli\/\d/);
});

test('Certified shows only beside Safe to connect', async () => {
  const safe = await run(['scan', 'o/r'], { scan: () => json(200, { ...SCAN, decision: 'safe', decision_reason: 'clean', certified_mark: true }) });
  assert.match(safe.out, /Safe to connect · Certified: clean/);
  const review = await run(['scan', 'o/r'], { scan: () => json(200, { ...SCAN, certified_mark: true }) });
  assert.doesNotMatch(review.out, /Certified/);
});

test('the worse of decision and effective_decision leads', async () => {
  const r = await run(['scan', 'o/r', '--fail-on', 'do_not_connect'], {
    scan: () => json(200, { ...SCAN, decision: 'safe', effective_decision: 'do_not_connect', effective_reason: 'its skill exfiltrates env vars' }),
  });
  assert.match(r.out, /Do not connect: its skill exfiltrates env vars/);
  assert.equal(r.code, cli.EXIT.FAILED);
});

test('"not_checked" or an unknown decision is no answer: never Safe, never a pass', async () => {
  for (const decision of ['not_checked', 'excellent']) {
    for (const trust_score of [null, 95]) {
      const body = { ...SCAN, decision, trust_score, effective_decision: 'safe', certified_mark: true };
      const r = await run(['scan', 'o/r', '--fail-on', 'do_not_connect'], { scan: () => json(200, body) });
      assert.equal(r.code, 2);
      assert.doesNotMatch(r.out, /Safe to connect|Certified/);
      const worse = await run(['scan', 'o/r', '--fail-on', 'do_not_connect'], {
        scan: () => json(200, { ...body, effective_decision: 'do_not_connect' }) });
      assert.equal(worse.code, 1);
    }
  }
  const empty = await run(['scan', 'o/r', '--fail-on', 'review'], {
    scan: () => json(200, { ...SCAN, decision: 'safe', trust_score: null }) });
  assert.equal(empty.code, 2);
  assert.doesNotMatch(empty.out, /Safe to connect/);
});

test('--fail-on: none by default, do_not_connect, review, and the = form', async () => {
  const dnc = () => json(200, { ...SCAN, decision: 'do_not_connect' });
  assert.equal((await run(['scan', 'o/r'], { scan: dnc })).code, 0);
  assert.equal((await run(['scan', 'o/r', '--fail-on', 'none'], { scan: dnc })).code, 0);
  const failed = await run(['scan', 'o/r', '--fail-on', 'do_not_connect'], { scan: dnc });
  assert.equal(failed.code, 1);
  assert.match(failed.err, /answer is Do not connect \(--fail-on do_not_connect\)/);
  assert.equal((await run(['scan', 'o/r', '--fail-on', 'do_not_connect'])).code, 0); // review
  assert.equal((await run(['scan', 'o/r', '--fail-on=review'])).code, 1);
  assert.equal((await run(['scan', 'o/r', '--fail-on', 'review'], { scan: dnc })).code, 1);
  const safe = () => json(200, { ...SCAN, decision: 'safe' });
  assert.equal((await run(['scan', 'o/r', '--fail-on', 'review'], { scan: safe })).code, 0);
  assert.equal((await run(['scan', 'o/r', '--fail-on', 'blocked'])).code, 2);
});

const CHECKING = () => json(202, { state: 'checking', status: 'checking', retry_after: 15 }, { 'retry-after': '15' });

test('a 202 with the default --fail-on none exits 0 with the still-checking note on stderr', async () => {
  const r = await run(['scan', 'npm:brand-new'], { scan: CHECKING });
  assert.equal(r.code, 0);
  assert.equal(r.out, '');
  assert.match(r.err, /Still checking npm:brand-new/);
  assert.match(r.err, /Try again in about 15 seconds, or add --retry 4/);
  assert.doesNotMatch(r.out + r.err, /undefined|\/100/);
  assert.deepEqual(r.slept, []);
});

test('a 202 with --fail-on set exits 3', async () => {
  for (const f of ['do_not_connect', 'review']) {
    const r = await run(['scan', 'npm:brand-new', '--fail-on', f], { scan: CHECKING });
    assert.equal(r.code, cli.EXIT.CHECKING);
    assert.equal(r.code, 3);
    assert.match(r.err, /Still checking/);
  }
});

test('a 202 that carries effective_decision prints it and honours --fail-on', async () => {
  const body = { state: 'checking', retry_after: 15, effective_decision: 'do_not_connect', effective_reason: 'its skill reads your SSH keys' };
  const failed = await run(['scan', 'skill:o/r', '--fail-on', 'do_not_connect'], { scan: () => json(202, body) });
  assert.equal(failed.code, 1);
  assert.match(failed.out, /Do not connect: its skill reads your SSH keys/);
  assert.match(failed.err, /failing because the answer is Do not connect/);
  const noFail = await run(['scan', 'skill:o/r'], { scan: () => json(202, body) });
  assert.equal(noFail.code, 0);
  assert.match(noFail.out, /Do not connect: its skill reads your SSH keys/);
  const review = await run(['scan', 'skill:o/r', '--fail-on', 'do_not_connect'], {
    scan: () => json(202, { ...body, effective_decision: 'review' }),
  });
  assert.equal(review.code, 3); // the repo's own answer is not in yet
  assert.match(review.out, /Review before you connect/);
});

test('--retry asks again after retry_after and prints the answer when it lands', async () => {
  const r = await run(['scan', 'npm:brand-new', '--retry', '3', '--fail-on', 'do_not_connect'], {
    scan: (i) => (i < 2 ? json(202, { state: 'checking', retry_after: 15 }) : json(200, SCAN)),
  });
  assert.equal(r.code, 0);
  assert.deepEqual(r.slept, [15000, 15000]);
  assert.match(r.err, /Still checking npm:brand-new; asking again in 15s \(1 of 3\)/);
  assert.match(r.out, /Review before you connect/);
});

test('--retry gives up when the check is still running: 3 with --fail-on, else 0', async () => {
  const r = await run(['scan', 'o/r', '--retry=2', '--fail-on', 'do_not_connect'], { scan: () => json(202, { retry_after: 500 }) });
  assert.equal(r.code, 3);
  assert.deepEqual(r.slept, [60000, 60000]); // capped at 60 s
  assert.equal((await run(['scan', 'o/r', '--retry=1'], { scan: () => json(202, {}) })).code, 0);
});

test('scan by MCP URL sends only the public endpoint', async () => {
  const r = await run(['scan', 'https://user:pw@MCP.Example.com/mcp?api_key=s3cret#frag']);
  assert.equal(r.code, 0);
  for (const c of r.calls) {
    assert.doesNotMatch(decodeURIComponent(c.url), /s3cret|user:pw|frag/);
  }
  const scanCall = r.calls.find((c) => c.url.includes('/public/scan/mcp?'));
  assert.equal(new URL(scanCall.url).searchParams.get('endpoint'), 'https://mcp.example.com/mcp');
  assert.ok(r.calls.some((c) => c.url.includes('surface=mcp&owner=mcp&repo=https%3A%2F%2Fmcp.example.com%2Fmcp')));
  assert.match(r.out, /Report\s+https:\/\/agentavow\.com\/check\/mcp\?endpoint=https%3A%2F%2Fmcp\.example\.com%2Fmcp/);
  assert.doesNotMatch(r.out + r.err, /s3cret|pw@/);
  assert.match(r.err, /sent as https:\/\/mcp\.example\.com\/mcp; the login, the query string and the fragment were not sent\)/);
});

test('the stderr note names only what was really dropped', async () => {
  const q = await run(['scan', 'https://mcp.example.com/mcp?x=1']);
  assert.match(q.err, /sent as https:\/\/mcp\.example\.com\/mcp; the query string was not sent\)/);
  assert.doesNotMatch(q.err, /login|fragment/);
  const caseOnly = await run(['scan', 'https://MCP.example.com/mcp']);
  assert.match(caseOnly.err, /\(sent as https:\/\/mcp\.example\.com\/mcp\)/);
  assert.doesNotMatch(caseOnly.err, /not sent|stay/);
  const same = await run(['scan', 'https://mcp.example.com/mcp']);
  assert.equal(same.err, '');
});

test('mcp:<url> works and an MCP server with no adoption data says so', async () => {
  const r = await run(['scan', 'mcp:https://mcp.deepwiki.com/mcp'], { adoption: () => json(200, { adoption_score_100: 0, headline: null }) });
  assert.match(r.out, /Adoption score\s+no public data for a hosted endpoint/);
  assert.match(r.out, /\n  https:\/\/mcp\.deepwiki\.com\/mcp\n/);
});

test('adoption is fail-open', async () => {
  const r = await run(['scan', 'o/r'], { adoption: () => { throw new Error('down'); } });
  assert.equal(r.code, 0);
  assert.match(r.out, /Adoption score\s+not available right now/);
});

test('a key-looking MCP URL is refused and nothing is sent', async () => {
  for (const url of [
    'https://mcp.example.com/u/123e4567-e89b-12d3-a456-426614174000/mcp',
    'https://mcp.example.com/s/sk-proj-Ab3dEfGhIjKlMnOpQrSt/mcp',
    'https://sk-live-Ab3dEfGhIjKlMnOpQrSt1.example.com/mcp',
    // empty authority: WHATWG URL would make the token the host
    'https:///Tok3nSecretValue99/mcp',
    'https:/Tok3nSecretValue99/mcp',
    'mcp:https:///Tok3nSecretValue99/mcp',
    'https://@/Tok3nSecretValue99/mcp',
    'https://:443/Tok3nSecretValue99/mcp',
    'https://\n/Tok3nSecretValue99/mcp',
    'https://\t/Tok3nSecretValue99/mcp',
  ]) {
    const r = await run(['scan', url]);
    assert.equal(r.code, 2, url);
    assert.equal(r.calls.length, 0, url);
    assert.match(r.err, /not sent/, url);
    assert.doesNotMatch(r.err, /123e4567|Ab3dEf|Tok3n|stay|sent as/, url);
  }
});

test('an http:// MCP URL is refused', async () => {
  const r = await run(['scan', 'http://mcp.example.com/mcp']);
  assert.equal(r.code, 2);
  assert.equal(r.calls.length, 0);
});

test('a GitHub URL, with or without more path, is read as the repo', async () => {
  for (const url of [
    'https://github.com/owner/repo',
    'https://github.com/owner/repo.git',
    'https://www.github.com/owner/repo/',
    'https://github.com/owner/repo/tree/main/src',
    'https://github.com/owner/repo/blob/0123456789abcdef0123456789abcdef01234567/README.md?token=zzz#L3',
  ]) {
    const r = await run(['scan', url]);
    assert.equal(r.code, 0, url);
    assert.deepEqual(r.calls.map((c) => c.url).filter((u) => !u.includes('/adoption?')), [`${API}/public/scan/owner/repo`], url);
    assert.doesNotMatch(r.calls.map((c) => c.url).join(' '), /zzz|tree|blob/, url);
  }
  assert.equal((await run(['scan', 'https://github.com/owner'])).code, 2);
  assert.equal((await run(['scan', 'https://github.com/../repo'])).code, 2);
});

test('owner, repo and skill parts made only of dots are refused', async () => {
  for (const t of ['./repo', 'owner/..', '../..', 'skill:../repo', 'skill:owner/.', 'skill:owner/repo/..', 'skill:owner/repo/a/./b', 'skill:owner/repo/.../x']) {
    const r = await run(['scan', t]);
    assert.equal(r.code, 2, t);
    assert.equal(r.calls.length, 0, t);
  }
  assert.equal((await run(['scan', 'owner/.dotfiles'])).code, 0);
});

test('skill:owner/repo[/path] uses the skill route and report', async () => {
  const r = await run(['scan', 'skill:anthropics/skills/skills/pdf']);
  assert.equal(r.code, 0);
  assert.ok(r.calls.some((c) => c.url === `${API}/public/scan/skill/anthropics/skills/skills/pdf`));
  assert.ok(r.calls.some((c) => c.url.includes('surface=openclaw&owner=anthropics&repo=skills')));
  assert.match(r.out, /Report\s+https:\/\/agentavow\.com\/check\/skill\/anthropics\/skills\/skills\/pdf/);
  assert.doesNotMatch(r.out, /Badge/);
  assert.equal((await run(['scan', 'skill:a/b/../c'])).code, 2);
  assert.equal((await run(['scan', 'skill:onlyowner'])).code, 2);
});

test('packages keep their routes and reports', async () => {
  const r = await run(['scan', 'npm:@scope/name']);
  assert.ok(r.calls.some((c) => c.url === `${API}/public/scan/package/npm/%40scope%2Fname`));
  assert.ok(r.calls.some((c) => c.url.includes('surface=npm&owner=npm&repo=%40scope%2Fname')));
  assert.match(r.out, /check\/pkg\/npm\/@scope\/name/);
  const hf = await run(['scan', 'hf:org/model']);
  assert.ok(hf.calls.some((c) => c.url.includes('surface=huggingface')));
  assert.equal((await run(['scan', 'foo:bar'])).code, 2);
});

test('API and network errors exit 2 with the detail', async () => {
  const bad = await run(['scan', 'https://mcp.example.com/mcp'], {
    scan: () => json(422, { detail: 'Scan error: could not handshake' }),
  });
  assert.equal(bad.code, 2);
  assert.match(bad.err, /HTTP 422\): Scan error: could not handshake/);
  const down = await run(['scan', 'o/r'], { scan: () => { throw new TypeError('fetch failed'); } });
  assert.equal(down.code, 2);
  assert.match(down.err, /could not reach AgentAvow/);
});

test('a missing score prints n/a, never undefined', async () => {
  const { trust_score: _drop, ...rest } = SCAN;
  const r = await run(['scan', 'o/r'], { scan: () => json(200, rest) });
  assert.match(r.out, /Trust score\s+n\/a/);
  assert.doesNotMatch(r.out, /undefined/);
});

test('usage, help and badge', async () => {
  assert.equal((await run([])).code, 0);
  assert.equal((await run(['--help'])).code, 0);
  assert.equal((await run(['nope', 'o/r'])).code, 2);
  assert.equal((await run(['scan'])).code, 2);
  assert.equal((await run(['scan', 'o/r', '--bogus'])).code, 2);
  const b = await run(['badge', 'you/repo']);
  assert.equal(b.code, 0);
  assert.equal(b.calls.length, 0);
  assert.match(b.out, /^\[!\[AgentAvow Trust\]\(https:\/\/agentavow\.com\/api\/v1\/public\/scan\/you\/repo\/badge\)\]/);
  const n = await run(['badge', 'npm/cli']); // the GitHub repo, not the npm package cli
  assert.match(n.out, /\/public\/scan\/repo\/npm\/cli\/badge\)\]\(https:\/\/agentavow\.com\/check\/npm\/cli\)/);
  assert.equal((await run(['badge', 'npm:chalk'])).code, 2);
});

// Same vectors as the Python gates' public_endpoint tests.
test('publicEndpoint drops login, query, fragment and ;params', () => {
  const cases = [
    ['https://user:pw@MCP.Example.com/mcp?api_key=s3cret#frag', 'https://mcp.example.com/mcp'],
    ['https://mcp.example.com:8443/v1/mcp?token=abc', 'https://mcp.example.com:8443/v1/mcp'],
    ['https://mcp.example.com/mcp;jsessionid=abc123?x=1', 'https://mcp.example.com/mcp'],
    ['https://[::1]:8443/mcp?x=1', 'https://[::1]:8443/mcp'],
    ['https://u:p@[2001:DB8::1]/mcp', 'https://[2001:db8::1]/mcp'],
    ['https://mcp.example.com/mcp-server-2025-06-18/mcp', 'https://mcp.example.com/mcp-server-2025-06-18/mcp'],
    ['https://mcp.example.com/sk-learn-mcp', 'https://mcp.example.com/sk-learn-mcp'],
    ['https://mcp.example.com/v1/auth/mcp', 'https://mcp.example.com/v1/auth/mcp'],
    ['https://mcp.example.com/mcp%3Fapi_key%3Ds3cret', 'https://mcp.example.com/mcp'],
    ['https://mcp.example.com/mcp%23frag', 'https://mcp.example.com/mcp'],
    ['https://mcp.example.com/mcp%3Bjsessionid%3Dx', 'https://mcp.example.com/mcp'],
    ['https://mcp.example.com/my%20server/mcp', 'https://mcp.example.com/my%20server/mcp'],
    ['https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-east-1.on.aws/mcp',
      'https://abcdefghijklmnopqrstuvwxyz012345.lambda-url.us-east-1.on.aws/mcp'],
  ];
  for (const [url, want] of cases) assert.equal(cli.publicEndpoint(url), want, url);
});

test('publicEndpoint refuses key-looking paths and hosts', () => {
  const paths = [
    'https://mcp.example.com/u/123e4567-e89b-12d3-a456-426614174000/mcp',
    `https://mcp.example.com/${'a'.repeat(40)}/mcp`,
    'https://mcp.example.com/k/abcd1234efgh5678/mcp',
    'https://mcp.example.com/s/sk_live_abcdefgh12ijklmnop/mcp',
    'https://mcp.example.com/m/hf_AbCdEfGhIjKlMnOpQrStUv/mcp',
    'https://mcp.example.com/t/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl/mcp',
    'https://mcp.example.com/key=abc/mcp',
    'https://mcp.example.com/x/client-secret=abc/mcp',
    'https://mcp.example.com/x/%252Fhidden/mcp',
    'https://mcp.example.com/hooks/xoxb-12345678-abcd/mcp',
    'https://mcp.example.com/gh/github_pat_11ABCDEFG/mcp',
    'https://mcp.example.com/aws/AKIAIOSFODNN7EXAMPLE/mcp',
    'https://mcp.example.com/t/ab12cd-34ef56-gh78ij-90kl12/mcp',
    'https://hf_AbCdEfGhIjKlMnOpQrStUv.example.com/mcp',
    'https://token=abc.example.com/mcp',
    'https://123e4567-e89b-12d3-a456-426614174000.mcp.example.com/mcp',
  ];
  for (const url of paths) assert.throws(() => cli.publicEndpoint(url), cli.CredentialedURLError, url);
  assert.throws(() => cli.publicEndpoint('https://mcp.example.com\\mcp'), cli.UnparseableURLError);
});
