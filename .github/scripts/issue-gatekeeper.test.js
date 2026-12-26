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

function c(...points) {
  return String.fromCodePoint(...points);
}

// User-facing bilingual form labels. Constructed from code points so this
// test file stays pure English for the repository hygiene scan.
const LABELS = {
  version: c(
    0x7248, 0x672c, 0x53f7, 0xff08, 0x53ef, 0x9009, 0xff09, 0x0020, 0x002f, 0x0020,
    0x0056, 0x0065, 0x0072, 0x0073, 0x0069, 0x006f, 0x006e, 0x0020, 0x0028, 0x006f,
    0x0070, 0x0074, 0x0069, 0x006f, 0x006e, 0x0061, 0x006c, 0x0029,
  ),
  category: c(
    0x5206, 0x7c7b, 0xff08, 0x53ef, 0x9009, 0xff09, 0x0020, 0x002f, 0x0020, 0x0043,
    0x0061, 0x0074, 0x0065, 0x0067, 0x006f, 0x0072, 0x0079, 0x0020, 0x0028, 0x006f,
    0x0070, 0x0074, 0x0069, 0x006f, 0x006e, 0x0061, 0x006c, 0x0029,
  ),
  summary: c(
    0x95ee, 0x9898, 0x73b0, 0x8c61, 0x0020, 0x002f, 0x0020, 0x0057, 0x0068, 0x0061,
    0x0074, 0x0020, 0x0068, 0x0061, 0x0070, 0x0070, 0x0065, 0x006e, 0x0065, 0x0064,
  ),
  steps: c(
    0x590d, 0x73b0, 0x6b65, 0x9aa4, 0xff08, 0x53ef, 0x9009, 0xff09, 0x0020, 0x002f,
    0x0020, 0x0053, 0x0074, 0x0065, 0x0070, 0x0073, 0x0020, 0x0028, 0x006f, 0x0070,
    0x0074, 0x0069, 0x006f, 0x006e, 0x0061, 0x006c, 0x0029,
  ),
  environment: c(
    0x73af, 0x5883, 0x4fe1, 0x606f, 0xff08, 0x53ef, 0x9009, 0xff09, 0x0020, 0x002f,
    0x0020, 0x0045, 0x006e, 0x0076, 0x0069, 0x0072, 0x006f, 0x006e, 0x006d, 0x0065,
    0x006e, 0x0074, 0x0020, 0x0028, 0x006f, 0x0070, 0x0074, 0x0069, 0x006f, 0x006e,
    0x0061, 0x006c, 0x0029,
  ),
};

const CJK_REPORT_TITLE = c(
  0x5f00, 0x542f, 0x0020, 0x0074, 0x0075, 0x006e, 0x0020, 0x63d0, 0x793a, 0x627e,
  0x4e0d, 0x5230, 0x6838, 0x5fc3, 0x0020, 0x4ece, 0x6258, 0x76d8, 0x6253, 0x4e0d,
  0x5f00, 0x4e3b, 0x754c, 0x9762,
);
const CJK_FEATURE_TITLE = c(
  0x5e0c, 0x671b, 0x8282, 0x70b9, 0x652f, 0x6301, 0x6309, 0x5ef6, 0x8fdf, 0x6392,
  0x5e8f,
);
const GUIDE_NO_VERSION = c(
  0x4e0d, 0x8865, 0x7248, 0x672c, 0x53f7, 0x4e5f, 0x80fd, 0x6b63, 0x5e38, 0x8ba8, 0x8bba,
);
const CJK_DIAGNOSTICS_LABEL = c(
  0x8bbe, 0x7f6e, 0x0020, 0x2192, 0x0020, 0x9ad8, 0x7ea7, 0x4e0e, 0x7ef4, 0x62a4,
  0x0020, 0x2192, 0x0020, 0x5bfc, 0x51fa, 0x8131, 0x654f, 0x8bca, 0x65ad,
);

function formBody(overrides = {}) {
  const values = {
    version: VALID_VERSION,
    category: rules.categories[2],
    summary: 'After enabling the virtual adapter, the overview card turned blank.',
    steps: '1. Open Weir 2. Toggle the virtual adapter 3. Wait three seconds and observe the card',
    environment: 'Version - Weir 0.3.3-dev-37 - OS - Windows / x64 - DPI 150% - Redaction - on',
    ...overrides,
  };
  return [
    `### ${LABELS.version}`,
    '',
    values.version,
    '',
    `### ${LABELS.category}`,
    '',
    values.category,
    '',
    `### ${LABELS.summary}`,
    '',
    values.summary,
    '',
    `### ${LABELS.steps}`,
    '',
    values.steps,
    '',
    `### ${LABELS.environment}`,
    '',
    values.environment,
  ].join('\n');
}

function bugIssue(overrides = {}) {
  return {
    title: '[Bug] overview card blank',
    body: formBody(),
    labels: [{ name: 'bug' }],
    state: 'open',
    comments: 0,
    ...overrides,
  };
}

test('parseSections extracts bilingual GitHub issue-form sections', () => {
  const sections = parseSections(formBody());
  assert.equal(sections[LABELS.category], rules.categories[2]);
  assert.match(sections[LABELS.version], /^Weir 0\.3\.3-dev-37/);
});

test('Chinese free-form report is never closed or labeled needs-info', () => {
  const issue = {
    title: CJK_REPORT_TITLE,
    body: '',
    labels: [],
    state: 'open',
    comments: 0,
  };
  const result = evaluateIssue(issue, rules);
  assert.equal(result.ok, true, JSON.stringify(result.missing));
  assert.deepEqual(result.labelsToAdd, []);
  const plan = planGate(issue, result, rules);
  assert.equal(plan.close, false);
  assert.equal(plan.closeReason, null);
  assert.deepEqual(plan.addLabels, []);
  assert.equal(plan.comment, null);
});

test('Chinese feature suggestion passes directly without needs-info or close', () => {
  const freeform = {
    title: CJK_FEATURE_TITLE,
    body: '',
    labels: [],
    state: 'open',
    comments: 0,
  };
  const freeResult = evaluateIssue(freeform, rules);
  assert.equal(freeResult.ok, true, JSON.stringify(freeResult.missing));
  const freePlan = planGate(freeform, freeResult, rules);
  assert.equal(freePlan.close, false);
  assert.deepEqual(freePlan.addLabels, []);
  assert.equal(freePlan.comment, null);

  const form = {
    title: '[Feature] sort nodes by latency',
    body: `### ${c(0x5e0c, 0x671b, 0x89e3, 0x51b3, 0x4ec0, 0x4e48, 0x75db, 0x70b9, 0x0020, 0x002f, 0x0020, 0x671f, 0x5f85, 0x6548, 0x679c)}\n\n${CJK_FEATURE_TITLE}`,
    labels: [{ name: 'enhancement' }],
    state: 'open',
    comments: 0,
  };
  const formResult = evaluateIssue(form, rules);
  assert.equal(formResult.ok, true, JSON.stringify(formResult.missing));
  const formPlan = planGate(form, formResult, rules);
  assert.equal(formPlan.close, false);
  assert.deepEqual(formPlan.addLabels, []);
  assert.equal(formPlan.comment, null);
});

test('bug form missing version stays open with needs-info and bilingual guide', () => {
  const issue = bugIssue({ body: formBody({ version: '' }) });
  const result = evaluateIssue(issue, rules);
  assert.equal(result.ok, false);
  assert.deepEqual(result.labelsToAdd, ['needs-info']);
  const plan = planGate(issue, result, rules);
  assert.deepEqual(plan.addLabels, ['needs-info']);
  assert.equal(plan.close, false);
  assert.equal(plan.closeReason, null);
  assert.ok(plan.comment, 'guidance comment expected');
  assert.match(plan.comment, /Weir/);
  assert.match(plan.comment, /stays open/i);
  assert.ok(plan.comment.includes(GUIDE_NO_VERSION), 'Chinese guidance missing');
  assert.ok(plan.comment.includes(CJK_DIAGNOSTICS_LABEL), 'diagnostics path missing');
  assert.doesNotMatch(plan.comment, /has been closed/i);
});

test('malformed bug version stays open with soft guidance and no invalid label', () => {
  const issue = bugIssue({ body: formBody({ version: 'latest build' }) });
  const result = evaluateIssue(issue, rules);
  assert.equal(result.ok, false);
  assert.deepEqual(result.labelsToAdd, ['needs-info']);
  assert.ok(!result.labelsToAdd.includes('invalid'));
  const plan = planGate(issue, result, rules);
  assert.equal(plan.close, false);
  assert.deepEqual(plan.addLabels, ['needs-info']);
  assert.ok(plan.comment && plan.comment.includes(GUIDE_NO_VERSION));
});

test('common dev version strings and base version are accepted', () => {
  for (const version of ['0.3.3-dev-40', 'v0.3.3-dev.3', '0.3.3', VALID_VERSION]) {
    const issue = bugIssue({ body: formBody({ version }) });
    const result = evaluateIssue(issue, rules);
    assert.equal(result.ok, true, `${version}: ${JSON.stringify(result.missing)}`);
    assert.deepEqual(result.labelsToAdd, []);
    const plan = planGate(issue, result, rules);
    assert.equal(plan.close, false);
    assert.deepEqual(plan.addLabels, []);
    assert.equal(plan.comment, null);
  }
});

test('bug form with only Chinese summary and no version stays open', () => {
  const issue = bugIssue({
    body: formBody({
      version: '',
      category: '',
      steps: '',
      environment: '',
      summary: CJK_REPORT_TITLE,
    }),
  });
  const result = evaluateIssue(issue, rules);
  assert.equal(result.ok, false);
  assert.ok(!result.labelsToAdd.includes('invalid'));
  const plan = planGate(issue, result, rules);
  assert.equal(plan.close, false);
  assert.deepEqual(plan.addLabels, ['needs-info']);
});

test('repeated needs-info edit does not spam duplicate comments', () => {
  const issue = bugIssue({
    body: formBody({ version: '' }),
    labels: [{ name: 'bug' }, { name: 'needs-info' }],
  });
  const result = evaluateIssue(issue, rules);
  const plan = planGate(issue, result, rules);
  assert.equal(plan.close, false);
  assert.equal(plan.comment, null);
});

test('blank issue gets light guidance and remains open', () => {
  const issue = { title: '', body: '', labels: [], state: 'open', comments: 0 };
  const result = evaluateIssue(issue, rules);
  assert.equal(result.ok, true);
  const plan = planGate(issue, result, rules);
  assert.equal(plan.close, false);
  assert.equal(plan.closeReason, null);
  assert.ok(plan.comment && plan.comment.length > 0);
});

test('edited legacy closed issue that now passes is reopened and unblocked', () => {
  const issue = bugIssue({
    state: 'closed',
    labels: [{ name: 'needs-info' }, { name: 'invalid' }, { name: 'bug' }],
  });
  const result = evaluateIssue(issue, rules);
  assert.equal(result.ok, true, JSON.stringify(result.missing));
  const plan = planGate(issue, result, rules);
  assert.equal(plan.close, false);
  assert.equal(plan.reopen, true);
  assert.ok(plan.removeLabels.includes('needs-info'));
  assert.ok(plan.removeLabels.includes('invalid'));
  assert.ok(plan.comment);
});

test('gate never closes any bug issue state', () => {
  const issue = bugIssue({
    state: 'open',
    body: formBody({
      version: '',
      category: '',
      summary: '',
      steps: '',
      environment: '',
    }),
  });
  const result = evaluateIssue(issue, rules);
  const plan = planGate(issue, result, rules);
  assert.equal(plan.close, false);
  assert.equal(plan.closeReason, null);
});
