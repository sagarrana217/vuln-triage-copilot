// Normalises OSV.dev advisory records (https://ossf.github.io/osv-schema/)
// into the small shape the triage engine needs. Pure, no I/O.
import { baseScore } from './cvss.js';

export function normaliseOsv(record, kevSet = new Set()) {
  if (!record || !record.id) return null;
  const aliases = record.aliases || [];
  const ids = [record.id, ...aliases].map((s) => s.toUpperCase());
  const v3 = (record.severity || []).find((s) => s.type === 'CVSS_V3' && /^CVSS:3/.test(s.score));
  const cvssVector = v3 ? v3.score : null;
  const cvssScore = cvssVector ? baseScore(cvssVector) : null;
  const fixed = [];
  for (const a of record.affected || []) {
    const name = a.package?.name;
    const ecosystem = a.package?.ecosystem;
    if (!name) continue;
    for (const r of a.ranges || []) {
      for (const e of r.events || []) {
        if (e.fixed && r.type !== 'GIT') fixed.push({ name, ecosystem, fixed: e.fixed });
      }
    }
  }
  const cwes = record.database_specific?.cwe_ids || [];
  const refs = (record.references || []).slice(0, 5).map((r) => ({ type: r.type, url: r.url }));
  return {
    id: record.id,
    aliases,
    summary: record.summary || (record.details || '').split('\n')[0].slice(0, 240),
    published: record.published || null,
    cvssVector,
    cvssScore,
    cwes,
    fixed,
    references: refs,
    kev: ids.some((id) => kevSet.has(id)),
    source: 'OSV.dev',
  };
}

// Several advisories (CVE + GHSA) often describe the same flaw; keep one.
export function dedupeVulns(vulns) {
  const seen = new Set();
  const out = [];
  for (const v of vulns) {
    if (!v) continue;
    const keys = [v.id, ...(v.aliases || [])].map((s) => s.toUpperCase());
    if (keys.some((k) => seen.has(k))) continue;
    keys.forEach((k) => seen.add(k));
    out.push(v);
  }
  return out;
}

// Minimal record for an ID that OSV does not know, so KEV status still shows.
export function stubVuln(id, kevSet = new Set()) {
  return {
    id, aliases: [], summary: 'No advisory data found on OSV.dev.', published: null,
    cvssVector: null, cvssScore: null, cwes: [], fixed: [], references: [],
    kev: kevSet.has(id.toUpperCase()), source: 'none',
  };
}
