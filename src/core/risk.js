// Turns extracted facts + advisory data into a triage decision: risk score,
// effective severity, Jira priority, SLA due date, labels and fix advice.
import { baseScore, severityFromScore, describeVector } from './cvss.js';

export const DEFAULT_POLICY = {
  slaDays: { Critical: 7, High: 30, Medium: 90, Low: 180 },
  kevSlaDays: 14,
  dueSoonDays: 3,
  priorityBySeverity: { Critical: 'Highest', High: 'High', Medium: 'Medium', Low: 'Low' },
};

const DAY = 24 * 60 * 60 * 1000;

export function mergePolicy(stored) {
  const p = stored || {};
  return {
    ...DEFAULT_POLICY,
    ...p,
    slaDays: { ...DEFAULT_POLICY.slaDays, ...(p.slaDays || {}) },
    priorityBySeverity: { ...DEFAULT_POLICY.priorityBySeverity, ...(p.priorityBySeverity || {}) },
  };
}

export function severityFromRisk(risk) {
  if (risk >= 90) return 'Critical';
  if (risk >= 70) return 'High';
  if (risk >= 40) return 'Medium';
  return 'Low';
}

function clamp(n, lo, hi) {
  return Math.max(lo, Math.min(hi, n));
}

// Pick the worst advisory so the issue is triaged on its most serious finding.
export function pickPrimary(vulns) {
  return [...vulns].sort((a, b) => {
    if (!!b.kev !== !!a.kev) return b.kev ? 1 : -1;
    return (b.cvssScore ?? -1) - (a.cvssScore ?? -1);
  })[0] || null;
}

export function computeRisk({ cvssScore, kev, signals, fixKnown }) {
  const factors = [];
  let score;
  if (cvssScore == null) {
    score = 50;
    factors.push({ label: 'No CVSS score found, starting from a neutral 50', delta: 0 });
  } else {
    score = Math.round(cvssScore * 10);
    factors.push({ label: `CVSS base score ${cvssScore.toFixed(1)}`, delta: score });
  }
  if (kev) {
    score += 20;
    factors.push({ label: 'Listed in CISA Known Exploited Vulnerabilities', delta: 20 });
  }
  if (signals?.exploitHints?.length) {
    score += 10;
    factors.push({ label: `Issue mentions exploitation (${signals.exploitHints.join(', ')})`, delta: 10 });
  }
  if (signals?.exposedHints?.length) {
    score += 10;
    factors.push({ label: `Affected asset looks exposed (${signals.exposedHints.join(', ').trim()})`, delta: 10 });
  }
  if (signals?.internalHints?.length && !signals?.exposedHints?.length) {
    score -= 15;
    factors.push({ label: `Affected asset looks internal (${signals.internalHints.join(', ')})`, delta: -15 });
  }
  if (fixKnown === false) {
    score += 5;
    factors.push({ label: 'No fixed version published yet', delta: 5 });
  }
  return { score: clamp(score, 0, 100), factors };
}

export function computeSla({ severity, kev, createdAt, now = Date.now(), policy = DEFAULT_POLICY }) {
  let days = policy.slaDays[severity] ?? policy.slaDays.Medium;
  if (kev) days = Math.min(days, policy.kevSlaDays);
  const created = new Date(createdAt || now).getTime();
  const due = created + days * DAY;
  const daysLeft = Math.ceil((due - now) / DAY);
  let status = 'on-track';
  if (daysLeft < 0) status = 'breached';
  else if (daysLeft <= policy.dueSoonDays) status = 'due-soon';
  return { days, dueDate: new Date(due).toISOString().slice(0, 10), daysLeft, status };
}

// Loose version comparison good enough for semver, PEP 440 and Maven
// release numbers: numeric parts compare numerically, a pre-release tag
// (2.0-beta9, 1.0.0-rc1) sorts before the release.
export function compareVersions(a, b) {
  const split = (v) => String(v).toLowerCase().split(/[.\-+_]/).filter(Boolean);
  const pa = split(a);
  const pb = split(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i];
    const y = pb[i];
    if (x === undefined) return /^\d/.test(y) ? -1 : 1;
    if (y === undefined) return /^\d/.test(x) ? 1 : -1;
    const nx = /^\d+$/.test(x);
    const ny = /^\d+$/.test(y);
    if (nx && ny) {
      const d = Number(x) - Number(y);
      if (d) return d < 0 ? -1 : 1;
    } else if (nx !== ny) {
      return nx ? 1 : -1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

// For each affected package, find the lowest version that fixes every known
// advisory: per advisory take the smallest fix above the current version,
// then take the highest of those.
export function fixAdvice(vulns, packages) {
  const byPkg = new Map();
  for (const v of vulns) {
    const perPkg = new Map();
    for (const f of v.fixed || []) {
      const key = `${f.ecosystem}|${f.name.toLowerCase()}`;
      const mentioned = packages.find((p) => `${p.ecosystem}|${p.name.toLowerCase()}` === key);
      if (!mentioned && packages.length) continue;
      if (mentioned && compareVersions(f.fixed, mentioned.version) <= 0) continue;
      const prev = perPkg.get(key);
      if (!prev || compareVersions(f.fixed, prev.fixed) < 0) perPkg.set(key, { ...f, current: mentioned?.version });
    }
    for (const [key, f] of perPkg) {
      const agg = byPkg.get(key) || { ...f, count: 0 };
      if (compareVersions(f.fixed, agg.fixed) > 0) agg.fixed = f.fixed;
      agg.count += 1;
      byPkg.set(key, agg);
    }
  }
  return [...byPkg.values()].slice(0, 6).map((f) => {
    const what = f.count > 1 ? `fixes all ${f.count} advisories found` : 'fixes the advisory found';
    return f.current
      ? `Upgrade ${f.name} from ${f.current} to ${f.fixed} or later (${f.ecosystem}); this ${what}.`
      : `Upgrade ${f.name} to ${f.fixed} or later (${f.ecosystem}); this ${what}.`;
  });
}

export function triage({ extraction, vulns = [], createdAt, now = Date.now(), policy: rawPolicy }) {
  const policy = mergePolicy(rawPolicy);
  // Vectors written in the issue itself win over advisory data: the reporter
  // may have re-scored for the local environment.
  const localScores = extraction.vectors
    .map((v) => ({ vector: v, score: baseScore(v) }))
    .filter((x) => x.score != null)
    .sort((a, b) => b.score - a.score);
  const primary = pickPrimary(vulns);
  const cvssScore = localScores[0]?.score ?? primary?.cvssScore ?? null;
  const cvssVector = localScores[0]?.vector ?? primary?.cvssVector ?? null;
  const kev = vulns.some((v) => v.kev);
  const anyFixData = vulns.some((v) => (v.fixed || []).length);
  const fixKnown = vulns.length ? anyFixData : undefined;

  const risk = computeRisk({ cvssScore, kev, signals: extraction.signals, fixKnown });
  const severity = severityFromRisk(risk.score);
  const sla = computeSla({ severity, kev, createdAt, now, policy });
  const cwes = [...new Set([...extraction.cwes, ...vulns.flatMap((v) => v.cwes || [])])];

  const labels = ['vuln-triage', `vuln-${severity.toLowerCase()}`];
  if (kev) labels.push('vuln-kev');
  if (sla.status === 'breached') labels.push('vuln-sla-breached');

  const found = extraction.cves.length + extraction.ghsas.length + extraction.packages.length + extraction.vectors.length;

  return {
    isVulnerability: found > 0,
    ids: [...extraction.cves, ...extraction.ghsas],
    cwes,
    packages: extraction.packages,
    vulns,
    primaryId: primary?.id ?? extraction.cves[0] ?? extraction.ghsas[0] ?? null,
    cvssScore,
    cvssVector,
    cvssSeverity: severityFromScore(cvssScore),
    vectorSummary: cvssVector ? describeVector(cvssVector) : null,
    kev,
    risk,
    severity,
    priority: policy.priorityBySeverity[severity],
    sla,
    labels,
    advice: fixAdvice(vulns, extraction.packages),
  };
}
