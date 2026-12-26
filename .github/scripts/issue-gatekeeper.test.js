'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { evaluateIssue, planGate, parseSections } = require('./issue-gatekeeper.js');

const rules = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'weir-issue-rules.json'), 'utf8'),
);

const VALID_VERSION = 'Weir 0.3.3-dev-37 (a8782cb218, 2026-12-25) - mihomo Meta v1.19.35 - Windows';

// Constructed from code points so this test file stays pure English.
const CJK_SUMMARY = String.fromCodePoint(
  0x5f00, 0x542f, 0x865a, 0x62df, 0x7f51, 0x5361, 0x540e, 0x6982, 0x89c8, 0x9875, 0x5361, 0x7247, 0x7a7a, 0x767d, 0x3002,
);
const CJK_STEPS = String.fromCodePoint(
  0x6253, 0x5f00, 0x5e94, 0x7528, 0x540e, 0x70b9, 0x51fb, 0x5f00, 0x5173, 0x5e76, 0x7b49, 0x5f85, 0x4e09, 0x79d2, 0x89c2, 0x5bdf, 0x7ed3, 0x679c, 0x3002,
);
const CJK_ENVIRONMENT = String.fromCodePoint(
  0x7cfb, 0x7edf, 0xff1a, 0x0057, 0x0069, 0x006e, 0x0064, 0x006f, 0x0077, 0x0073, 0x0020, 0x002f, 0x0020, 0x0078, 0x0036, 0x0034, 0x0020, 0x00b7, 0x0020, 0x8131, 0x654f, 0x5df2, 0x5f00, 0x542f,
);

function formBody(overrides = {}) {
  const values = {
    version: VALID_VERSION,
    category: rules.categories[0],
    summary: 'After enabling the virtual adapter, the overview card turned blank.',
    steps: '1. Open Weir 2. Toggle the virtual adapter 3. Wait three seconds and observe the card',
    environment: 'Version - Weir 0.3.3-dev-37 - OS - Windows / x64 - DPI 150% - Redaction - on',
    ...overrides,
  };
  return [
    `### ${rules.fields.version.label}`,
    '',
    values.version,
    '',
    `### ${rules.fields.category.label}`,
    '',
    values.category,
    '',
    `### ${rules.fields.summary.label}`,
    '',
    values.summary,
    '',
    `### ${rules.fields.steps.label}`,
    '',
    values.steps,
    '',
    `### ${rules.fields.environment.label}`,
    '',
    values.environment,
  ].join('\n');
}

test('parseSections extracts GitHub issue-form sections', () => {
  const sections = parseSections(formBody());
  assert.equal(sections[rules.fields.category.label], rules.categories[0]);
  assert.match(sections[rules.fields.version.label], /^Weir 0\.3\.3-dev-37/);
});

test('valid client-prefilled issue passes the gate with no blocking labels', () => {
  const result = evaluateIssue({ body: formBody() }, rules);
  assert.equal(result.ok, true, JSON.stringify(result.missing));
  assert.deepEqual(result.labelsToAdd, []);
  const plan = planGate({ state: 'open', labels: [] }, result, rules);
  assert.equal(plan.close, false);
  assert.equal(plan.reopen, false);
  assert.equal(plan.comment, null);
});

test('Chinese prose with an objective version string and sufficient length passes', () => {
  const body = formBody({
    summary: CJK_SUMMARY,
    steps: CJK_STEPS,
    environment: CJK_ENVIRONMENT,
  });
  const result = evaluateIssue({ body }, rules);
  assert.equal(result.ok, true, JSON.stringify(result.missing));
});

test('base version string with 10-hex hash and UTC date also passes', () => {
  const baseVersion = 'Weir 0.3.3 (a8782cb218-dirty, 2026-12-25) - mihomo Meta v1.19.35 - Windows';
  const result = evaluateIssue({ body: formBody({ version: baseVersion }) }, rules);
  assert.equal(result.ok, true, JSON.stringify(result.missing));
});

test('missing fields are rejected with invalid + needs-info labels and closed', () => {
  const body = formBody({ version: '', summary: '', steps: '' });
  const result = evaluateIssue({ body }, rules);
  assert.equal(result.ok, false);
  assert.ok(result.missing.some((line) => line.includes(rules.fields.version.label)));
  assert.ok(result.missing.some((line) => line.includes(rules.fields.summary.label)));
  assert.ok(result.missing.some((line) => line.includes(rules.fields.steps.label)));
  const plan = planGate({ state: 'open', labels: [] }, result, rules);
  assert.deepEqual(plan.addLabels, ['invalid', 'needs-info']);
  assert.equal(plan.close, true);
  assert.equal(plan.reopen, false);
  assert.match(plan.comment, /missing required information/);
});

test('placeholder text and a malformed version are rejected', () => {
  const body = formBody({
    version: 'Weir latest',
    summary: 'none',
    steps: '1234567890123456',
    environment: '...',
  });
  const result = evaluateIssue({ body }, rules);
  assert.equal(result.ok, false);
  assert.ok(result.missing.some((line) => line.includes(rules.fields.version.label)));
  assert.ok(result.missing.some((line) => line.includes(rules.fields.summary.label)));
  assert.ok(result.missing.some((line) => line.includes(rules.fields.steps.label)));
  assert.ok(result.missing.some((line) => line.includes(rules.fields.environment.label)));
});

test('repeated invalid edit does not spam duplicate comments', () => {
  const result = evaluateIssue({ body: formBody({ summary: 'none' }) }, rules);
  const plan = planGate(
    { state: 'closed', labels: [{ name: 'invalid' }, { name: 'needs-info' }] },
    result,
    rules,
  );
  assert.equal(plan.close, false);
  assert.equal(plan.comment, null);
  assert.deepEqual(plan.addLabels, ['invalid', 'needs-info']);
});

test('edited issue that now passes is reopened and unblocked', () => {
  const result = evaluateIssue({ body: formBody() }, rules);
  const plan = planGate(
    { state: 'closed', labels: [{ name: 'invalid' }, { name: 'needs-info' }, { name: 'bug' }] },
    result,
    rules,
  );
  assert.equal(result.ok, true);
  assert.equal(plan.reopen, true);
  assert.deepEqual(plan.removeLabels, ['invalid', 'needs-info']);
  assert.match(plan.comment, /reopened/);
});
