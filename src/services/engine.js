// Orchestrates one triage: read the issue, extract facts, look up advisories,
// score, find related Jira work and Confluence runbooks.
import { kvs } from '@forge/kvs';
import { extractAll } from '../core/extract.js';
import { triage, mergePolicy, computeSla, DEFAULT_POLICY } from '../core/risk.js';
import { getKev, lookupVulns } from './advisories.js';
import {
  getIssue, findRelatedIssues, findRunbooks, setIssueProperty, applyChanges, addComment, searchJira, PROPERTY_KEY,
} from './atlassian.js';

const POLICY_KEY = 'policy:v1';
const MANAGED_SEVERITY_LABELS = ['vuln-critical', 'vuln-high', 'vuln-medium', 'vuln-low'];

export async function getPolicy() {
  try {
    return mergePolicy(await kvs.get(POLICY_KEY));
  } catch {
    return mergePolicy(null);
  }
}

export async function savePolicy(input) {
  const slaDays = {};
  for (const sev of ['Critical', 'High', 'Medium', 'Low']) {
    const n = Number(input?.slaDays?.[sev]);
    slaDays[sev] = Number.isFinite(n) && n >= 1 && n <= 730 ? Math.round(n) : DEFAULT_POLICY.slaDays[sev];
  }
  const kev = Number(input?.kevSlaDays);
  const policy = {
    slaDays,
    kevSlaDays: Number.isFinite(kev) && kev >= 1 && kev <= 365 ? Math.round(kev) : DEFAULT_POLICY.kevSlaDays,
    autoLabel: input?.autoLabel !== false,
  };
  await kvs.set(POLICY_KEY, policy);
  return mergePolicy(policy);
}

export function storedSummary(result) {
  return {
    v: 1,
    analysedAt: new Date().toISOString(),
    ids: result.ids.slice(0, 10),
    primaryId: result.primaryId,
    cvssScore: result.cvssScore,
    kev: result.kev,
    riskScore: result.risk.score,
    severity: result.severity,
    slaDays: result.sla.days,
    dueDate: result.sla.dueDate,
  };
}

export async function analyseIssue(issueKey, { who = 'user', withContext = true, persist = true } = {}) {
  const issue = await getIssue(issueKey, who);
  const extraction = extractAll(issue.text);
  const [policy, kev] = await Promise.all([getPolicy(), getKev()]);
  const ids = [...extraction.cves, ...extraction.ghsas];
  const { vulns, warnings } = ids.length || extraction.packages.length
    ? await lookupVulns({ ids, packages: extraction.packages }, kev.set)
    : { vulns: [], warnings: [] };
  const result = triage({ extraction, vulns, createdAt: issue.created, policy });

  let related = [];
  let runbooks = { pages: [], available: true };
  if (withContext && result.isVulnerability) {
    const pkgNames = extraction.packages.map((p) => p.name.split(':').pop());
    const terms = [...ids, ...pkgNames];
    const runbookTerms = [...ids, ...result.cwes, ...pkgNames];
    [related, runbooks] = await Promise.all([
      findRelatedIssues(issue.key, terms, who),
      findRunbooks(runbookTerms, who),
    ]);
  }

  if (persist && result.isVulnerability) {
    try {
      // The stored summary is app metadata, so it is written as the app.
      await setIssueProperty(issue.key, storedSummary(result), 'app');
    } catch (e) {
      console.warn('save property failed', issue.key, e.message);
      warnings.push('Could not save the triage result on the issue.');
    }
  }

  return {
    issue: {
      key: issue.key, summary: issue.summary, labels: issue.labels, priority: issue.priority,
      dueDate: issue.dueDate, status: issue.status,
    },
    result,
    related,
    runbooks,
    kev: { count: kev.count, version: kev.version, fetchedAt: kev.fetchedAt },
    warnings,
  };
}

// ---- Applying a triage --------------------------------------------------

const t = (text, marks) => ({ type: 'text', text, ...(marks ? { marks } : {}) });
const p = (...content) => ({ type: 'paragraph', content });
const li = (...content) => ({ type: 'listItem', content: [p(...content)] });

export function triageCommentAdf(analysis, appliedBy = 'Vuln Triage Copilot') {
  const r = analysis.result;
  const bold = [{ type: 'strong' }];
  const items = [
    li(t('Risk: ', bold), t(`${r.risk.score}/100 (${r.severity}) → priority ${r.priority}`)),
    li(t('CVSS: ', bold), t(r.cvssScore != null ? `${r.cvssScore.toFixed(1)} ${r.cvssVector || ''}` : 'not available')),
    li(t('SLA: ', bold), t(`fix within ${r.sla.days} days, due ${r.sla.dueDate} (${r.sla.status})`)),
  ];
  if (r.kev) items.push(li(t('Known exploited: ', bold), t('listed in the CISA KEV catalogue')));
  const factors = r.risk.factors.map((f) => li(t(`${f.delta >= 0 ? '+' : ''}${f.delta}  ${f.label}`)));
  const content = [
    p(t(`Triage by ${appliedBy} for `, bold), t(r.ids.join(', ') || 'reported packages')),
    { type: 'bulletList', content: items },
    p(t('Why this score', bold)),
    { type: 'bulletList', content: factors },
  ];
  if (r.advice.length) {
    content.push(p(t('Suggested fix', bold)));
    content.push({ type: 'bulletList', content: r.advice.map((a) => li(t(a))) });
  }
  if (analysis.related?.length) {
    content.push(p(t('Related issues: ', bold), t(analysis.related.map((x) => x.key).join(', '))));
  }
  return { type: 'doc', version: 1, content };
}

export async function applyTriage(issueKey, { who = 'user', comment = true, setPriority = true, setDueDate = true } = {}) {
  const analysis = await analyseIssue(issueKey, { who });
  const r = analysis.result;
  if (!r.isVulnerability) {
    return { applied: false, message: `${issueKey} does not mention a CVE, GHSA, CVSS vector or versioned package.` };
  }
  const removeLabels = MANAGED_SEVERITY_LABELS.filter((l) => !r.labels.includes(l) && analysis.issue.labels.includes(l));
  const changes = await applyChanges(issueKey, {
    labels: r.labels,
    removeLabels,
    priority: setPriority ? r.priority : null,
    dueDate: setDueDate ? r.sla.dueDate : null,
  }, who);
  if (comment) {
    try {
      await addComment(issueKey, triageCommentAdf(analysis), who);
      changes.done.push('comment');
    } catch (e) {
      changes.warnings.push('comment: could not be added');
    }
  }
  return {
    applied: true,
    issueKey,
    severity: r.severity,
    priority: r.priority,
    riskScore: r.risk.score,
    dueDate: r.sla.dueDate,
    labels: r.labels,
    done: changes.done,
    warnings: [...analysis.warnings, ...changes.warnings],
  };
}

// ---- Project dashboard --------------------------------------------------

export async function projectDashboard(projectKey, who = 'user') {
  const issues = await searchJira(
    `project = "${projectKey.replace(/"/g, '')}" AND labels = vuln-triage ORDER BY created DESC`,
    { who, max: 100, fields: ['summary', 'status', 'created', 'priority', 'assignee'], properties: [PROPERTY_KEY] },
  );
  const policy = await getPolicy();
  const now = Date.now();
  const rows = issues.map((i) => {
    const s = i.properties?.[PROPERTY_KEY] || {};
    const done = i.fields?.status?.statusCategory?.key === 'done';
    const sla = s.severity
      ? computeSla({ severity: s.severity, kev: s.kev, createdAt: i.fields.created, now, policy })
      : null;
    return {
      key: i.key,
      summary: i.fields?.summary,
      status: i.fields?.status?.name,
      done,
      assignee: i.fields?.assignee?.displayName || 'Unassigned',
      primaryId: s.primaryId || (s.ids || [])[0] || '—',
      riskScore: s.riskScore ?? null,
      severity: s.severity || 'Unknown',
      kev: !!s.kev,
      cvssScore: s.cvssScore ?? null,
      dueDate: sla?.dueDate || null,
      daysLeft: sla?.daysLeft ?? null,
      slaStatus: done ? 'done' : sla?.status || 'unknown',
    };
  });
  rows.sort((a, b) => (a.done - b.done) || ((b.riskScore ?? -1) - (a.riskScore ?? -1)));
  const open = rows.filter((r) => !r.done);
  return {
    projectKey,
    rows,
    totals: {
      open: open.length,
      breached: open.filter((r) => r.slaStatus === 'breached').length,
      dueSoon: open.filter((r) => r.slaStatus === 'due-soon').length,
      kev: open.filter((r) => r.kev).length,
      critical: open.filter((r) => r.severity === 'Critical').length,
    },
    policy,
  };
}

// ---- Background jobs ----------------------------------------------------

// New issues that mention a vulnerability get labelled and scored straight away.
export async function autoTriageNewIssue(issueKey) {
  const policy = await getPolicy();
  if (policy.autoLabel === false) return { skipped: 'auto-label disabled' };
  const analysis = await analyseIssue(issueKey, { who: 'app', withContext: false });
  if (!analysis.result.isVulnerability) return { skipped: 'no vulnerability found' };
  await applyChanges(issueKey, { labels: analysis.result.labels }, 'app');
  return { labelled: analysis.result.labels };
}

// Daily: re-check open vulnerability issues. Escalate any whose CVE was newly
// added to the KEV catalogue, and flag SLA breaches.
export async function dailyWatch() {
  const kev = await getKev();
  const policy = await getPolicy();
  const issues = await searchJira('labels = vuln-triage AND statusCategory != Done ORDER BY created ASC', {
    who: 'app', max: 100, fields: ['created', 'labels'], properties: [PROPERTY_KEY],
  });
  const report = { checked: issues.length, escalated: [], breached: [] };
  for (const i of issues) {
    const s = i.properties?.[PROPERTY_KEY];
    if (!s) continue;
    const labels = i.fields?.labels || [];
    const nowKev = (s.ids || []).some((id) => kev.set.has(id.toUpperCase()));
    if (nowKev && !s.kev) {
      const res = await applyTriage(i.key, { who: 'app' });
      report.escalated.push({ key: i.key, priority: res.priority });
      continue;
    }
    const sla = computeSla({ severity: s.severity, kev: s.kev, createdAt: i.fields.created, policy });
    if (sla.status === 'breached' && !labels.includes('vuln-sla-breached')) {
      await applyChanges(i.key, { labels: ['vuln-sla-breached'] }, 'app');
      report.breached.push(i.key);
    }
  }
  console.log('daily watch', JSON.stringify(report));
  return report;
}
