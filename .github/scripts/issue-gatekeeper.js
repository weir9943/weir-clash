'use strict';

/**
 * Pure rule engine shared by the Issue Gatekeeper workflow and its Node tests.
 * The gate is deliberately non-punitive: it never closes issues. Feature
 * requests, questions, and free-form feedback pass through untouched; bug
 * reports missing a recognizable version only receive a soft `needs-info`
 * label and a bilingual guidance comment. Keep this file free of GitHub API
 * calls.
 */

// Labels rendered by the bilingual GitHub issue forms. English canonical labels
// from .github/weir-issue-rules.json stay supported for the in-app feedback
// assistant and for issues created before the bilingual forms shipped.
const FORM_LABEL_ALIASES = {
  version: [
    '版本号（可选） / Version (optional)',
    'Version (optional)',
    'Standard version',
  ],
  category: [
    '分类（可选） / Category (optional)',
    'Category (optional)',
    'Category',
  ],
  summary: [
    '问题现象 / What happened',
    'What happened',
    'What went wrong (brief)',
  ],
  steps: [
    '复现步骤（可选） / Steps (optional)',
    'Steps (optional)',
    'What you did (steps to reproduce)',
  ],
  environment: [
    '环境信息（可选） / Environment (optional)',
    'Environment (optional)',
    'Environment & redaction check',
  ],
};

const FEATURE_LABELS = ['enhancement', 'feature', 'suggestion', 'question'];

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

function fieldSection(sections, rules, key) {
  const field = rules.fields && rules.fields[key];
  const candidates = [];
  if (field && field.label) candidates.push(field.label);
  for (const alias of FORM_LABEL_ALIASES[key] || []) candidates.push(alias);
  for (const label of candidates) {
    const value = findSection(sections, label);
    if (value) return value;
  }
  return '';
}

function hasFieldHeading(sections, rules, key) {
  const field = rules.fields && rules.fields[key];
  const candidates = [];
  if (field && field.label) candidates.push(field.label);
  for (const alias of FORM_LABEL_ALIASES[key] || []) candidates.push(alias);
  const keys = Object.keys(sections).map(normalizeComparable);
  return candidates.some((label) => keys.includes(normalizeComparable(label)));
}

function issueLabelNames(issue) {
  return ((issue && issue.labels) || [])
    .map((label) => (typeof label === 'string' ? label : label && label.name ? label.name : ''))
    .filter(Boolean)
    .map((name) => name.toLowerCase());
}

function classifyIssue(issue, rules, sections) {
  const labels = issueLabelNames(issue);
  const title = normalizeBlock(issue && issue.title);
  const body = normalizeBlock(issue && issue.body);
  const featureLabel = labels.some((label) => FEATURE_LABELS.includes(label));
  const bugLabel = labels.includes('bug');
  const featureTitle =
    /^\s*\[?(?:feature|suggestion|enhancement)\]?/i.test(title) ||
    title.includes('[建议]') ||
    title.includes('[功能]') ||
    title.includes('功能建议');
  const bugTitle = /^\s*\[?bug\]?/i.test(title) || title.includes('[Bug]');
  const hasBugSections = ['version', 'category', 'summary', 'steps', 'environment'].some((key) =>
    hasFieldHeading(sections, rules, key),
  );
  if (featureLabel || featureTitle) return 'feature';
  if (bugLabel || bugTitle || hasBugSections) return 'bug';
  if (!title && !body) return 'blank';
  return 'freeform';
}

function evaluateIssue(issue, rules) {
  const sections = parseSections(issue && issue.body ? issue.body : '');
  const kind = classifyIssue(issue, rules, sections);
  const labels = rules.labels || { invalid: 'invalid', needs_info: 'needs-info' };
  const needsInfo = labels.needs_info || 'needs-info';
  const invalid = labels.invalid || 'invalid';
  const result = {
    kind,
    ok: true,
    missing: [],
    labelsToAdd: [],
    labelsToRemove: [],
    versionPresent: false,
    versionAccepted: false,
  };
  if (kind !== 'bug') return result;

  const version = normalizeBlock(fieldSection(sections, rules, 'version'));
  result.versionPresent = Boolean(version);
  let accepted = false;
  if (version) {
    const pattern = rules.accepted_version_regex || rules.version_regex;
    try {
      accepted = new RegExp(pattern, 'i').test(version);
    } catch (_err) {
      accepted = false;
    }
  }
  result.versionAccepted = accepted;
  if (!accepted) {
    result.ok = false;
    result.missing.push(
      version
        ? 'Version string was not recognized; guidance only, the issue stays open.'
        : 'Version is optional; add it if convenient, otherwise the issue still stays open.',
    );
    result.labelsToAdd = [needsInfo];
    result.labelsToRemove = [];
    return result;
  }
  result.labelsToRemove = [needsInfo, invalid];
  return result;
}

function needsVersionComment() {
  return [
    '感谢反馈！这条 Issue 会保持开启，不影响正常讨论。',
    '如果方便，可以在 Weir 底部版本栏查看版本号，或打开「设置 → 高级与维护 → 导出脱敏诊断」获取版本与脱敏环境信息（例如 0.3.3-dev-40、v0.3.3-dev.3）；不补版本号也能正常讨论。',
    '请勿粘贴订阅地址、节点密码或令牌等敏感信息。',
    '',
    'Thanks for the report! This issue stays open and you can keep discussing it normally.',
    'If convenient, copy the version from the version footer in Weir, or use Settings → Advanced & maintenance → Export redacted diagnostics (for example 0.3.3-dev-40 or v0.3.3-dev.3). Adding the version is optional; you can keep discussing without it.',
    'Please do not paste subscription URLs, node credentials, or tokens.',
  ].join('\n');
}

function blankGuidanceComment() {
  return [
    '看起来这条 Issue 还没有标题或正文。欢迎补充你遇到的问题或建议，中英文都可以；这条 Issue 会保留，不会自动关闭。',
    '',
    'It looks like this issue is empty. Feel free to add what happened or what you would like to see in Chinese or English; it stays open and will not be closed automatically.',
  ].join('\n');
}

function reopenedComment() {
  return [
    '感谢补充！已识别到版本信息，已移除 needs-info 标签，这条 Issue 保持开启。',
    '',
    'Thanks for the update! The version is recognized, the needs-info label was removed, and this issue stays open.',
  ].join('\n');
}

function planGate(issue, evaluation, rules) {
  const labels = rules.labels || { invalid: 'invalid', needs_info: 'needs-info' };
  const needsInfoLabel = labels.needs_info || 'needs-info';
  const invalidLabel = labels.invalid || 'invalid';
  const current = issueLabelNames(issue);
  const state = String((issue && issue.state) || 'open').toLowerCase();
  const comments = Number(issue && issue.comments) || 0;
  const wasNeedsInfo = current.includes(needsInfoLabel.toLowerCase());
  const wasInvalid = current.includes(invalidLabel.toLowerCase());
  const base = {
    addLabels: [],
    removeLabels: [],
    comment: null,
    close: false,
    reopen: false,
    closeReason: null,
  };

  if (evaluation.kind === 'blank') {
    return {
      ...base,
      comment: comments === 0 ? blankGuidanceComment() : null,
    };
  }
  if (evaluation.kind !== 'bug') {
    const removeLabels = [needsInfoLabel, invalidLabel].filter((label) =>
      current.includes(label.toLowerCase()),
    );
    return { ...base, removeLabels };
  }
  if (evaluation.ok) {
    const removeLabels = [needsInfoLabel, invalidLabel].filter((label) =>
      current.includes(label.toLowerCase()),
    );
    const wasBlocked = wasNeedsInfo || wasInvalid;
    return {
      ...base,
      removeLabels,
      comment: wasBlocked ? reopenedComment() : null,
      reopen: wasBlocked && state === 'closed',
    };
  }
  return {
    ...base,
    addLabels: wasNeedsInfo ? [] : [needsInfoLabel],
    removeLabels: wasInvalid ? [invalidLabel] : [],
    comment: wasNeedsInfo ? null : needsVersionComment(),
  };
}

module.exports = {
  normalizeBlock,
  normalizeComparable,
  isPlaceholder,
  parseSections,
  classifyIssue,
  evaluateIssue,
  planGate,
  needsVersionComment,
  blankGuidanceComment,
  reopenedComment,
};
