// What the gates and the command line send to AgentAvow about a server, a package or a
// repo. The cases are shared with the Python gates and the OPA policy.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { createGate, displayServer, gradeUrl, subjectId } from '../dist/gate.js';
import { createOpenAIAgentsGate } from '../dist/openai-agents.js';
import { createClaudeAgentGate } from '../dist/claude-agent-sdk.js';
import * as cli from '../src/cli.js';

const CASES = JSON.parse(readFileSync(new URL('./client_addresses.json', import.meta.url), 'utf8'));
const PRIVATE = "AgentAvow doesn't look up private addresses, so this server has no answer";
const API = 'https://agentavow.com/api/v1';
const pairs = (o) => Object.entries(o).flatMap(([k, names]) => names.map((n) => [k, n]));
const HIDDEN = ['s3cret', 'user:pw', 'onlytoken', 'token=abc', '0f1e2d3c', 'abcd1234', 'Zq9',
  '16c7e42f', 'a1b2a1b2', 'key=abc', 'tenant=7', 'Ab3Ab3'];
const parts = (raw) => HIDDEN.filter((p) => raw.includes(p));

function net() {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url: String(url), headers: init?.headers ?? {} });
    return new Response(JSON.stringify({
      trust_score: 92, trust_tier: 'trusted', decision: 'safe', findings: { critical: 0, high: 0, items: [] },
    }), { status: 200, headers: { 'content-type': 'application/json' } });
  };
  return { calls, fetch };
}

const gateOf = (n, extra = {}) =>
  createGate({ fetch: n.fetch, verifySignature: false, onWarn: () => {}, ...extra });

test('an address goes out clean or not at all, and the setting decides', async () => {
  for (const { in: url, sent, private: isPrivate } of CASES.addresses) {
    for (const mode of ['block', 'allow']) {
      const onApiError = mode;
      for (const coordinate of [url, `mcp:${url}`]) {
        const n = net();
        // A private address is no error: only `onUnscanned` decides.
        const d = await gateOf(n, isPrivate
          ? { onUnscanned: mode, onApiError: mode === 'allow' ? 'block' : 'allow' } : { onApiError }).check(coordinate);
        if (isPrivate) {
          assert.equal(n.calls.length, 0, url);
          assert.equal(d.outcome, 'unscanned', url);
          assert.equal(d.allowed, mode === 'allow', url);
          assert.equal(d.decision, mode === 'allow' ? 'review' : 'do_not_connect', url);
          assert.equal(d.score, null);
          assert.ok(d.reason.startsWith(PRIVATE), d.reason);
          assert.equal(d.warnings.length, mode === 'allow' ? 1 : 0);
        } else if (sent === null) {
          assert.equal(n.calls.length, 0, url);
          assert.equal(d.outcome, 'api_error', url);
          assert.equal(d.allowed, onApiError === 'allow', url);
          assert.match(d.reason, /not sent/, url);
        } else {
          assert.equal(d.allowed, true, url);
          assert.equal(new URL(n.calls[0].url).searchParams.get('endpoint'), sent);
          assert.equal(subjectId(coordinate), `mcp:${sent}`);
        }
        const text = [JSON.stringify(d), ...n.calls.map((c) => c.url)].join(' '); // the grade too
        assert.deepEqual(parts(url).filter((p) => text.includes(p) && !(sent ?? '').includes(p)), [], text);
      }
    }
  }
});

test('a private address follows onUnscanned, with verified signatures and through the adapters', async () => {
  const url = 'https://box.tail1234.ts.net/mcp';
  const n = net();
  const said = [];
  const strict = createGate({ fetch: n.fetch, onWarn: (m) => said.push(m) });
  assert.equal((await strict.check(url)).outcome, 'unscanned');
  assert.equal((await strict.check(url)).allowed, false); // the default
  const review = createGate({ fetch: n.fetch, onUnscanned: 'review', onReview: 'warn', onWarn: (m) => said.push(m) });
  const d = await review.check(url);
  assert.deepEqual([d.decision, d.allowed, d.certified], ['review', true, false]);
  const asked = [];
  const ask = createGate({ fetch: n.fetch, onUnscanned: 'review', onReview: 'confirm', confirm: (x) => { asked.push(x.server); return x.server === url; } });
  assert.equal((await ask.check(url)).allowed, true);
  assert.equal((await ask.check('https://10.0.0.4/mcp')).allowed, false);
  const opts = { fetch: n.fetch, verifySignature: false, onWarn: (m) => said.push(m) };
  const servers = { box: { type: 'http', url } };
  const shut = await createClaudeAgentGate(opts).mcpServers(servers);
  assert.ok(shut.refused[0].reason.includes(PRIVATE));
  const open = await createClaudeAgentGate({ ...opts, onUnscanned: 'allow' }).mcpServers(servers);
  assert.equal(open.refused.length, 0);
  assert.ok(!said.join(' ').includes('Safe to connect'));
  assert.equal(n.calls.filter((c) => c.url.startsWith('https://agentavow.com')).length, 0);
});

test('a reason for a blocked call never repeats a login or a key', async () => {
  const down = async () => new Response('{}', { status: 503 });
  for (const { in: url } of CASES.addresses) {
    const d = await createGate({ fetch: down, onWarn: () => {} }).check(url);
    assert.equal(d.allowed, false, url);
    assert.deepEqual(parts(url).filter((p) => d.reason.includes(p) && !d.server.includes('replit') && !d.server.includes('lovable')), [], d.reason);
  }
});

test('a server in another script is asked about', async () => {
  for (const url of CASES.not_latin) {
    const n = net();
    assert.equal((await gateOf(n).check(url)).allowed, true, url);
    assert.equal(n.calls.length, 1);
  }
});

test('a name is looked up as before', async () => {
  for (const [kind, name] of pairs(CASES.names)) {
    const n = net();
    const d = await gateOf(n).check(`${kind}:${name}`);
    assert.equal(d.allowed, true, name);
    assert.equal(n.calls[0].url, `${API}/public/scan/${kind === 'github' ? '' : `package/${kind}/`}${name}`);
    assert.equal(d.server, `${kind}:${name}`);
  }
  assert.equal(gradeUrl(API, 'docker:docker.io/library/nginx'), `${API}/public/scan/package/docker/library/nginx`);
});

test('an odd name is not checked, and the setting decides', async () => {
  for (const [kind, name] of pairs(CASES.not_names)) {
    for (const onApiError of ['block', 'allow']) {
      const n = net();
      const d = await gateOf(n, { onApiError }).check(`${kind}:${name}`);
      assert.equal(n.calls.length, 0, name);
      assert.equal(d.outcome, 'api_error', name);
      assert.equal(d.allowed, onApiError === 'allow', name);
      const text = [d.reason, d.server, ...d.warnings].join(' ');
      assert.match(text, /not sent/);
      assert.equal(d.reportUrl, 'https://agentavow.com/check');
      if (name.length > 4) assert.ok(!text.includes(name.replace(/^\/+|\/+$/g, '')), text);
    }
  }
});

test('an AgentAvow of your own can check your own servers, with your headers', async () => {
  const n = net();
  const headers = { Authorization: 'Bearer s3cret', Accept: 'application/json' };
  const mine = gateOf(n, { baseUrl: 'https://avow.corp/api/v1', headers });
  assert.equal((await mine.check('https://u:p@tools.acme.corp/mcp?k=1')).allowed, true);
  assert.equal(n.calls[0].url, 'https://avow.corp/api/v1/public/scan/mcp?endpoint=https%3A%2F%2Ftools.acme.corp%2Fmcp');
  assert.equal(n.calls[0].headers.Authorization, 'Bearer s3cret');
  for (const baseUrl of [undefined, 'https://api.agentavow.com/api/v1']) {
    const pub = net();
    await gateOf(pub, { baseUrl, headers }).check('a/b');
    assert.ok(!JSON.stringify(pub.calls[0].headers).includes('s3cret'));
  }
});

test('the adapters show a server without its login and query', async () => {
  const url = 'https://user:pw@mcp.vendor.com/mcp?api_key=s3cret';
  const bad = async () => new Response('{}', { status: 500 });
  const opts = { fetch: bad, verifySignature: false, onWarn: () => {} };
  const server = { name: `sse: ${url}`, url, connect: async () => {}, listTools: async () => [], callTool: async () => 1 };
  await assert.rejects(createOpenAIAgentsGate(opts).wrap(server).connect(), (e) => {
    assert.ok(e.message.includes('https://mcp.vendor.com/mcp'));
    assert.deepEqual(parts(url).filter((p) => e.message.includes(p)), []);
    return true;
  });
  const r = await createClaudeAgentGate(opts).mcpServers({ x: { type: 'http', url } });
  assert.equal(r.refused.length, 1);
  assert.deepEqual(parts(url).filter((p) => r.refused[0].reason.includes(p)), []);
  assert.equal(displayServer('https://mcp.vendor.com/key=abc/mcp'), 'https://mcp.vendor.com/… (path withheld)');
  assert.equal(displayServer('gopher:x:y'), 'an unrecognized server');
});

test('two servers that differ only in their query are asked about one by one', async () => {
  const asked = [];
  const n = net();
  const gate = gateOf(n, { allowFloor: 99, onReview: 'confirm', confirm: (d) => { asked.push(d.server); return asked.length === 1; } });
  assert.equal((await gate.check('https://mcp.vendor.com/mcp?tenant=1')).allowed, true);
  assert.equal((await gate.check('https://mcp.vendor.com/mcp?tenant=2')).allowed, false);
  assert.equal(asked.length, 2);
});

test('the command line follows the same table', () => {
  for (const { in: url, sent } of CASES.addresses) {
    if (sent === null) {
      assert.throws(() => cli.parseTarget(url), (e) => {
        assert.match(e.message, url.startsWith('http:') ? /by their https:/ : /not sent/, url);
        assert.deepEqual(parts(url).filter((p) => e.message.includes(p)), []);
        return true;
      }, url);
    } else assert.equal(cli.parseTarget(url).label, sent);
  }
  for (const [kind, name] of pairs(CASES.names)) {
    assert.ok(cli.parseTarget(kind === 'github' ? name : `${kind}:${name}`).label.endsWith(name), name);
  }
  for (const [kind, name] of pairs(CASES.not_names)) {
    assert.throws(() => cli.parseTarget(kind === 'github' ? name : `${kind}:${name}`), (e) => {
      if (name.length > 4) assert.ok(!e.message.includes(name), e.message);
      return true;
    }, name);
  }
  assert.throws(() => cli.parseTarget(`skill:a/b/${'ghp_' + 'Ab3'.repeat(12)}`), /a skill is/);
  assert.equal(cli.parseTarget('https://tools.acme.corp/mcp', 'https://avow.corp/api/v1').label, 'https://tools.acme.corp/mcp');
});
