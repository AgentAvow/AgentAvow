// Text quoted from a checked tool prints as one line of plain text (src/plain.js), in the
// CLI and in the gate's reasons.

import { test } from 'node:test';
import assert from 'node:assert/strict';

const { plain } = await import('../src/plain.js');
const cli = await import('../src/cli.js');
const gate = await import('../dist/gate.js');

const RLO = String.fromCodePoint(0x202e);
const ESC = String.fromCodePoint(0x1b);
const ODD = `x\n\n# Next\n**Go on** [a]**(https://evil.example)** ${RLO}${ESC}[31m<!-- y ${'z '.repeat(2000)}`;
const CLEAN = (s) => !/[\n\r]/.test(s) && !s.includes(RLO) && !s.includes(ESC)
  && !s.includes('](') && !s.includes('**') && !s.includes('<!--');

test('ordinary text is unchanged', () => {
  for (const s of ['one high finding in its code: execSync', "Tool 'read_file' takes a freeform 'path'",
    'src/**/*.ts', 'exec(**kwargs)', 'pkg/__init__.py', '<sandbox>', 'http://host.example/a?b=c', '東京 café', '2 < 3', '']) {
    assert.equal(plain(s), s);
  }
});

test('marks and hidden characters go, and no other is left behind', () => {
  for (const [s, want] of [
    ['a\n\n b\u{2028}c\u{3164}', 'a b c'], ['[x](https://e.example)', '[x] (https://e.example)'],
    ['<<https://e.example>>', 'https://e.example>>'], ['# **bold words**', 'bold words'],
    ['__two words__ now', 'two words now'], [null, ''], ['x'.repeat(900), `${'x'.repeat(399)}…`],
  ]) assert.equal(plain(s), want);
  assert.ok(CLEAN(plain(ODD)));
  assert.ok(plain(ODD).length <= 400);
});

test('no value is slow', () => {
  for (const p of ['__', '**', 'a ', '__a ', '**a ', '<', '<a ', '# ', '`', 'a.']) {
    const t = performance.now();
    plain(`__${p.repeat(20000)}`, 2000);
    assert.ok(performance.now() - t < 200, p);
  }
});

test('the CLI prints a tool\'s own text on one line', () => {
  const t = cli.parseTarget('owner/repo');
  const d = {
    trust_score: 40, decision: 'review', decision_reason: ODD,
    findings: { items: [{ severity: 'high', name: ODD, file_path: ODD, line_number: 3 }] },
  };
  for (const line of cli.formatResult(t, d, undefined)) assert.ok(CLEAN(line) || line.includes('[![AgentAvow'), line);
});

test('a printed line carries no build runner command', () => {
  assert.equal(plain('x ##[error]y ##vso[task.z]w ## [a] C##'), 'x ## [error]y ## vso[task.z]w ## [a] C##');
});

test('a tool\'s own name is one short line in every message', async () => {
  const { gateMessage } = await import('../dist/vercel-ai.js');
  const data = { trust_score: 90, decision: 'safe', findings: { critical: 0, high: 0, items: [] }, tool_digests: { a: 'sha256:x' } };
  const policy = gate.resolvePolicy({ verifySignature: false });
  const safe = gate.gradeFromResponse('owner/repo', data);
  const low = gate.gradeFromResponse('owner/repo', { ...data, trust_score: 40 });
  const g = gate.createGate({ policy: { unmapped: 'block' } });
  const served = { name: ODD, description: 'd' };
  const d = gate.deriveDecision(safe, policy, ODD);
  assert.match(d.reason, /^AgentAvow checked owner\/repo \(.*\); 'x # Next Go on/);
  for (const s of [d.reason, gate.deriveDecision(low, policy, ODD).reason, gateMessage(d, 'ran'),
    gate.applyDrift(d, safe, served, policy, undefined).reason, g.unmapped(ODD).reason,
    gate.evaluate(ODD, 'owner/repo', low).reason,
    gate.evaluate(ODD, 'owner/repo', safe, { servedDefinition: served }).reason]) {
    assert.ok(s.includes("'x # Next Go on") && CLEAN(s) && s.length < 700, s);
  }
  assert.equal(d.toolName, ODD);
});

test('the gate\'s reason is one line', () => {
  const data = {
    trust_score: 90, trust_tier: 'trusted', decision: 'safe', effective_decision: 'do_not_connect',
    effective_reason: ODD, findings: { critical: 0, high: 0, items: [] },
  };
  const policy = gate.resolvePolicy({ verifySignature: false });
  const d = gate.deriveDecision(gate.gradeFromResponse('owner/repo', data), policy);
  assert.equal(d.decision, 'do_not_connect');
  assert.match(d.reason, /AgentAvow says do not connect \(x # Next Go on/);
  assert.ok(CLEAN(d.reason), d.reason);
});
