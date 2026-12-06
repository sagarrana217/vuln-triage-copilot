import Resolver from '@forge/resolver';
import {
  analyseIssue, applyTriage, projectDashboard, getPolicy, savePolicy, autoTriageNewIssue, dailyWatch,
} from './services/engine.js';
import { getKev, refreshKev, lookupVulns } from './services/advisories.js';
import { extractAll } from './core/extract.js';
import { triage } from './core/risk.js';

// ---- UI Kit resolvers ---------------------------------------------------

const resolver = new Resolver();

const issueKeyFrom = (req) => req.payload?.issueKey || req.context?.extension?.issue?.key;
const projectKeyFrom = (req) => req.payload?.projectKey || req.context?.extension?.project?.key;

const safe = (fn) => async (req) => {
  try {
    return { ok: true, data: await fn(req) };
  } catch (e) {
    console.error(e);
    return { ok: false, error: e.message };
  }
};

resolver.define('analyse', safe((req) => analyseIssue(issueKeyFrom(req))));
resolver.define('apply', safe((req) => applyTriage(issueKeyFrom(req), {
  comment: req.payload?.comment !== false,
  setPriority: req.payload?.setPriority !== false,
  setDueDate: req.payload?.setDueDate !== false,
})));
resolver.define('dashboard', safe((req) => projectDashboard(projectKeyFrom(req))));
resolver.define('getPolicy', safe(() => getPolicy()));
resolver.define('savePolicy', safe((req) => savePolicy(req.payload?.policy)));
resolver.define('refreshKev', safe(async () => {
  const c = await refreshKev();
  return { count: c.count, version: c.version, fetchedAt: c.at };
}));

export const resolverHandler = resolver.getDefinitions();

// ---- Rovo actions (also exposed as MCP tools) ---------------------------

const ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]+-\d+$/;

function pickIssueKey(payload) {
  const key = String(payload?.issueKey || payload?.context?.jira?.issueKey || '').trim().toUpperCase();
  if (!ISSUE_KEY_RE.test(key)) throw new Error('Please give a Jira issue key such as SEC-12.');
  return key;
}

function compactAnalysis(a) {
  const r = a.result;
  return {
    issueKey: a.issue.key,
    summary: a.issue.summary,
    isVulnerability: r.isVulnerability,
    identifiers: r.ids,
    packages: r.packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`),
    cwes: r.cwes,
    cvss: r.cvssScore != null ? { score: r.cvssScore, vector: r.cvssVector, meaning: r.vectorSummary } : null,
    knownExploited: r.kev,
    riskScore: r.risk.score,
    riskFactors: r.risk.factors.map((f) => `${f.delta >= 0 ? '+' : ''}${f.delta} ${f.label}`),
    severity: r.severity,
    recommendedPriority: r.priority,
    sla: r.sla,
    fixAdvice: r.advice,
    advisories: r.vulns.slice(0, 6).map((v) => ({
      id: v.id, aliases: v.aliases.slice(0, 3), summary: v.summary, cvss: v.cvssScore, kev: v.kev,
    })),
    relatedIssues: a.related,
    runbooks: a.runbooks.pages,
    currentPriority: a.issue.priority,
    currentLabels: a.issue.labels,
    warnings: a.warnings,
  };
}

export async function actionAnalyseIssue(payload) {
  try {
    return compactAnalysis(await analyseIssue(pickIssueKey(payload), { who: 'user' }));
  } catch (e) {
    return { error: e.message };
  }
}

export async function actionApplyTriage(payload) {
  try {
    return await applyTriage(pickIssueKey(payload), { who: 'user', comment: payload?.addComment !== false });
  } catch (e) {
    return { error: e.message };
  }
}

export async function actionLookupVulnerability(payload) {
  try {
    const text = String(payload?.query || '');
    const extraction = extractAll(text);
    const ids = [...extraction.cves, ...extraction.ghsas];
    if (!ids.length && !extraction.packages.length) {
      return { error: 'Give a CVE id, a GHSA id or a package with version (for example lodash@4.17.20).' };
    }
    const kev = await getKev();
    const { vulns, warnings } = await lookupVulns({ ids, packages: extraction.packages }, kev.set);
    const r = triage({ extraction, vulns });
    return {
      query: text,
      advisories: vulns.slice(0, 10).map((v) => ({
        id: v.id, aliases: v.aliases.slice(0, 4), summary: v.summary, cvss: v.cvssScore, vector: v.cvssVector,
        knownExploited: v.kev, fixedIn: v.fixed.slice(0, 4), cwes: v.cwes,
      })),
      worstCase: { cvss: r.cvssScore, severity: r.severity, riskScore: r.risk.score, sla: r.sla.days },
      fixAdvice: r.advice,
      kevCatalogVersion: kev.version,
      warnings,
    };
  } catch (e) {
    return { error: e.message };
  }
}

export async function actionSlaReport(payload) {
  try {
    const projectKey = String(payload?.projectKey || payload?.context?.jira?.projectKey || '').trim().toUpperCase();
    if (!/^[A-Z][A-Z0-9_]+$/.test(projectKey)) return { error: 'Please give a Jira project key such as SEC.' };
    const d = await projectDashboard(projectKey);
    return {
      projectKey,
      totals: d.totals,
      openItems: d.rows.filter((r) => !r.done).slice(0, 25).map((r) => ({
        key: r.key, summary: r.summary, id: r.primaryId, risk: r.riskScore, severity: r.severity,
        kev: r.kev, dueDate: r.dueDate, daysLeft: r.daysLeft, sla: r.slaStatus, assignee: r.assignee,
      })),
      policy: d.policy.slaDays,
    };
  } catch (e) {
    return { error: e.message };
  }
}

// ---- Triggers -----------------------------------------------------------

export async function onIssueCreated(event) {
  const key = event?.issue?.key;
  if (!key) return;
  try {
    const r = await autoTriageNewIssue(key);
    console.log('auto triage', key, JSON.stringify(r));
  } catch (e) {
    console.error('auto triage failed', key, e.message);
  }
}

export async function onSchedule() {
  try {
    await dailyWatch();
  } catch (e) {
    console.error('daily watch failed', e.message);
  }
}
