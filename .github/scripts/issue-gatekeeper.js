'use strict';

/**
 * Pure rule engine shared by the Issue Gatekeeper workflow and its Node tests.
 * The rules (version regex, minimum lengths, placeholders, categories) live in
 * .github/weir-issue-rules.json, which the Rust feedback assistant also embeds
 * at compile time. Keep this file free of GitHub API calls.
 */

function normalizeBlock(value) {
  const text = String(value == null ? '' : value).replace(/\r\n?/g, '\n').trim();
  if (!text || text === '_No response_' || text === '_No Response_') return '';
  return text;
}

function normalizeComparable(value) {
  // Strip whitespace, punctuation, and symbols across scripts so English and
  // Chinese prose are measured by their actual content characters.
  return String(value == null ? '' : value)
    .toLowerCase()
    .replace(/[\s\p{P}\p{S}]/gu, '');
}

function isPlaceholder(value, rules) {
  const comparable = normalizeComparable(value);
  if (!comparable) return true;
  const placeholders = (rules.placeholder_values || []).map(normalizeComparable);
  if (placeholders.includes(comparable)) return true;
  const chars = [...comparable];
  if (chars.every((ch) => ch === chars[0])) return true;
  if (/^\d+$/.test(comparable)) return true;
  return placeholders.some((item) => {
    const itemChars = [...item];
    if (itemChars.length < 2) return false;
    const repeated = Array.from({ length: Math.ceil(chars.length / itemChars.length) }, () => itemChars)
      .flat()
      .slice(0, chars.length)
      .join('');
    return comparable === repeated;
  });
}

function parseSections(body) {
  const sections = {};
  const lines = normalizeBlock(body).split('\n');
  let current = null;
  let buffer = [];
  const flush = () => {
    if (current) {
      const text = buffer.join('\n').trim();
      sections[current] = text === '_No response_' ? '' : text;
    }
  };
  for (const line of lines) {
    const match = /^###\s+(.+?)\s*$/.exec(line);
    if (match) {
      flush();
      current = match[1].trim();
      buffer = [];
    } else if (current) {
      buffer.push(line);
    }
  }
  flush();
  return sections;
}

function findSection(sections, label) {
  if (Object.prototype.hasOwnProperty.call(sections, label)) return sections[label];
  const target = normalizeComparable(label);
  for (const key of Object.keys(sections)) {
    if (normalizeComparable(key) === target) return sections[key];
  }
  return '';
}

function evaluateIssue(issue, rules) {
  const fields = rules.fields;
  const sections = parseSections(issue && issue.body ? issue.body : '');
  const missing = [];
  const labels = rules.labels || { invalid: 'invalid', needs_info: 'needs-info' };

  const version = normalizeBlock(findSection(sections, fields.version.label));
  let versionOk = false;
  if (!version) {
    missing.push(`Missing "${fields.version.label}". Copy it from About Weir or use the feedback assistant.`);
  } else {
    try {
      versionOk = new RegExp(rules.version_regex).test(version);
    } catch (_err) {
      versionOk = false;
    }
    if (!versionOk) {
      missing.push(
        `"${fields.version.label}" is malformed (expected a string like Weir 0.2.0-dev-320 (394092fc45, 2026-12-18)).`,
      );
    }
  }

  const category = normalizeBlock(findSection(sections, fields.category.label));
  if (!category) {
    missing.push(`Missing "${fields.category.label}". Pick one option from the form dropdown.`);
  } else if (!(rules.categories || []).includes(category)) {
    missing.push(`"${fields.category.label}" is not one of the available options. Pick a valid option.`);
  }

  const checks = [
    ['summary', fields.summary.label, rules.summary_min_chars],
    ['steps', fields.steps.label, rules.steps_min_chars],
    ['environment', fields.environment.label, rules.environment_min_chars],
  ];
  for (const [key, label, minChars] of checks) {
    const value = normalizeBlock(findSection(sections, label));
    const comparable = normalizeComparable(value);
    if (!value) {
      missing.push(`Missing "${label}".`);
    } else if ([...comparable].length < minChars) {
      missing.push(`"${label}" is too short (at least ${minChars} characters required). Add more specific details.`);
    } else if (isPlaceholder(value, rules)) {
      missing.push(`"${label}" looks like placeholder content. Describe the real situation.`);
    }
  }

  const ok = missing.length === 0;
  return {
    ok,
    missing,
    labelsToAdd: ok ? [] : [labels.invalid, labels.needs_info],
    labelsToRemove: ok ? [labels.invalid, labels.needs_info] : [],
  };
}

function issueLabelNames(issue) {
  return ((issue && issue.labels) || [])
    .map((label) => (typeof label === 'string' ? label : label && label.name ? label.name : ''))
    .filter(Boolean)
    .map((name) => name.toLowerCase());
}

function blockedComment(missing, rules) {
  const labels = rules.labels || { invalid: 'invalid', needs_info: 'needs-info' };
  const items = missing.map((line) => `- ${line}`).join('\n');
  return [
    'Thanks for the report. This issue is missing required information, so it has been closed and labeled `' +
      labels.invalid +
      '` / `' +
      labels.needs_info +
      '`.',
    '',
    'Please add the following details:',
    items,
    '',
    '**Quickest way to complete the form:** open Weir -> click the version footer in Settings -> About Weir -> Copy version. Dev builds can also click the `!` button in the bottom-right corner to use the feedback assistant, which fills in the standard version, environment summary, and redacted diagnostics.',
    '',
    'After editing this issue, the gate will remove the labels and reopen it automatically.',
  ].join('\n');
}

function reopenedComment() {
  return 'The required information is now present. The `invalid` / `needs-info` labels were removed and this issue was reopened. Thanks for the details.';
}

function planGate(issue, evaluation, rules) {
  const labels = rules.labels || { invalid: 'invalid', needs_info: 'needs-info' };
  const current = issueLabelNames(issue);
  const wasBlocked =
    current.includes(labels.invalid.toLowerCase()) || current.includes(labels.needs_info.toLowerCase());
  const state = String((issue && issue.state) || 'open').toLowerCase();
  if (!evaluation.ok) {
    return {
      addLabels: evaluation.labelsToAdd,
      removeLabels: [],
      comment: wasBlocked ? null : blockedComment(evaluation.missing, rules),
      close: state === 'open',
      reopen: false,
      closeReason: 'not_planned',
    };
  }
  const removeLabels = evaluation.labelsToRemove.filter((label) => current.includes(label.toLowerCase()));
  return {
    addLabels: [],
    removeLabels,
    comment: wasBlocked ? reopenedComment() : null,
    close: false,
    reopen: wasBlocked && state === 'closed',
    closeReason: null,
  };
}

module.exports = {
  normalizeBlock,
  normalizeComparable,
  isPlaceholder,
  parseSections,
  evaluateIssue,
  planGate,
  blockedComment,
  reopenedComment,
};
