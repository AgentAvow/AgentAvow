// What TrustClient sends: only the form each call takes. Every other word is neither sent nor
// repeated. The tests walk the client's functions by themselves, so a new one fails here until it
// has an example. A stand-in on this machine takes the requests, as they arrive.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync } from 'node:fs';

import { AgentGraphError, TrustClient } from '../index.js';
import { VERSION } from '../dist/gate.js';

const ID = '123e4567-e89b-12d3-a456-426614174000';
const DID = `did:web:agentgraph.co:agents:${ID}`;
const PASSWORD = 'pw-f00'; // made up, as are the keys below
const KEY = 'ghp_0123456789abcdef0123456789abcdef0123';
const KEYS = [
  KEY, 'github_pat_' + '0aB'.repeat(10), 'glpat-' + 'aB3-'.repeat(5), 'sk-proj-' + 'aB3d'.repeat(8),
  'npm_' + 'aB3d'.repeat(9), 'AKIA' + 'AB12'.repeat(4), 'sk_live_' + 'Ab3'.repeat(8), 'rk_live_' + 'Ab3'.repeat(8),
  'pk_test_' + 'Ab3'.repeat(8), 'AIza' + 'Sy4-_'.repeat(7), 'tvly-' + 'aB3d'.repeat(8), 'figd_' + 'aB3-_'.repeat(8),
  're_aB3dE5fG_' + 'hJ7k'.repeat(6), 'BSA' + 'aB3-_c9'.repeat(4), 'agw_' + 'aB3d'.repeat(8)];
const PASTED = [
  `https://bob:${PASSWORD}@mcp.vendor.com/mcp`, `https://mcp.vendor.com/mcp?token=${PASSWORD}`,
  `https://mcp.vendor.com/mcp#${PASSWORD}`, `mcp.vendor.com/mcp?token=${PASSWORD}`,
  `bob:${PASSWORD}@vendor.com`, `bob:${PASSWORD}@vendor.com/a`, `token=${PASSWORD}`,
  `did:web:bob:${PASSWORD}@vendor.com`, `did:web:vendor.com?token=${PASSWORD}`, `${DID}#${PASSWORD}`,
  `${DID}/../../x?a=${PASSWORD}`, `https://mcp.vendor.com/${KEY}/mcp`, `mcp.vendor.com/${KEY}/mcp`,
  `git+https://${KEY}@github.com/owner/repo.git`, `https://${KEY}@github.com/you`, `${KEY}@github.com/owner/repo`,
  `repo?token=${PASSWORD}`, `repo#${PASSWORD}`, `repo/${KEY}`, `repo%3Ftoken=${PASSWORD}`, `Bearer ${KEY}`,
  `did:web:vendor.com:${KEY}`, `did:key:${KEY}`, `owner/${KEY}`, `repo\n${PASSWORD}`, ...KEYS];

// One call of every function that works, and what it asks for.
const CALLS = {
  getAggregate: [[DID], `/api/v1/aggregate/${DID}`],
  getContributions: [[DID], `/api/v1/aggregate/${DID}/contributions`],
  verify: [[DID], `/api/v1/aggregate/${DID}`],
  checkRepo: [['vercel', 'next.js'], '/api/v1/public/scan/vercel/next.js'],
  getJwks: [[], '/.well-known/jwks.json'],
  verifyEnvelope: [[{ note: PASSWORD }], '/.well-known/jwks.json'],
};
const WITH_A_WORD = ['getAggregate', 'getContributions', 'verify', 'checkRepo'];

let asked = [];
let client;
let server;
test.before(async () => {
  server = http.createServer((req, res) => {
    asked.push(`${req.method} ${req.url}`);
    res.setHeader('content-type', 'application/json');
    res.end('{"keys": []}');
  });
  await new Promise((done) => { server.listen(0, '127.0.0.1', done); });
  client = new TrustClient(`http://127.0.0.1:${server.address().port}`);
});
test.after(() => { server.closeAllConnections?.(); server.close(); });

async function notSent(name, args, hidden) {
  asked = [];
  await assert.rejects(client[name](...args), (err) => {
    const text = `${err} ${err.message} ${err.stack} ${JSON.stringify(err)} ${err.cause}`;
    assert.ok(err instanceof AgentGraphError && err.statusCode === null, name);
    assert.ok(err.message.startsWith('Not sent: '), err.message);
    for (const word of hidden) assert.ok(!text.includes(word), `${name} repeats what it was given`);
    return true;
  }, `${name} sent it`);
  assert.deepEqual(asked, [], name);
}

test('every function of the client has an example', () => {
  const all = Object.getOwnPropertyNames(TrustClient.prototype)
    .filter((n) => n !== 'constructor' && !n.startsWith('_'));
  assert.deepEqual(all.sort(), Object.keys(CALLS).sort());
});

test('the form a call takes goes out as before', async () => {
  for (const [name, [args, path]] of Object.entries(CALLS)) {
    asked = [];
    await client[name](...args);
    assert.equal(asked[0], `GET ${path}`, name);
    assert.ok(!asked.join(' ').includes(PASSWORD), name);
  }
});

test('anything else is neither sent nor repeated', async () => {
  for (const name of WITH_A_WORD) {
    const right = CALLS[name][0];
    for (let i = 0; i < right.length; i++) {
      for (const pasted of PASTED) {
        for (const value of [pasted, ` ${pasted}\n`, [pasted]]) {
          await notSent(name, right.map((w, k) => (k === i ? value : w)), [PASSWORD, ...KEYS]);
        }
      }
    }
  }
});

test('a missing or empty word is not sent either', async () => {
  for (const name of ['getAggregate', 'getContributions', 'verify']) {
    for (const value of [undefined, null, '', ' ', 'did:', 'did:web:', 'did:web:localhost', ID, {}]) await notSent(name, [value], []);
  }
  for (const [owner, repo] of [['you'], [], ['', 'repo'], ['you', ''], ['you', '.'], ['..', 'repo'], ['you', 'a b'],
    ['you/repo', ''], ['skill/you', 'repo']]) {
    await notSent('checkRepo', [owner, repo], []);
  }
});

test('ordinary DIDs and repos go out', async () => {
  for (const did of ['did:web:example.com', 'did:web:example.com%3A8443:a:b', DID, `did:web:agentgraph.co:users:${ID}`,
    'did:web:agentgraph.co:bots:trust-guide', 'did:web:github.com:vercel:next.js',
    'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK']) {
    asked = [];
    await client.getAggregate(did);
    assert.deepEqual(asked, [`GET /api/v1/aggregate/${did}`]);
  }
  for (const [owner, repo] of [['a', '.github'], ['o_o', 'x-y'], ['x', 're_implementing_GPT2_from_scratch'],
    ['x', 're_Zero_2024_season_downloads'], ['x', 'pk_utils'], ['x', 'bsa-tools'], ['x', 'sk-tools-2024'], ['you', 'repo.git']]) {
    asked = [];
    await client.checkRepo(owner, repo);
    assert.deepEqual(asked, [`GET /api/v1/public/scan/${owner}/${repo}`]);
  }
});

test('an address in the place of the owner never had an answer, and is refused', async () => {
  for (const owner of ['https://github.com/you', 'http://github.com/you', 'github.com/you']) await notSent('checkRepo', [owner, 'repo'], []);
});

test('a key in the host of a DID is not sent', async () => {
  await notSent('getAggregate', [`did:web:${'sk-' + 'ab3d'.repeat(8)}.vendor.com`], ['ab3dab3d']);
});

test('the version is one', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8'));
  assert.deepEqual([VERSION, lock.version, lock.packages[''].version], [pkg.version, pkg.version, pkg.version]);
  assert.match(readFileSync(new URL('../CHANGELOG.md', import.meta.url), 'utf8'), new RegExp(`^## ${pkg.version.replaceAll('.', '\\.')} `, 'm'));
});
