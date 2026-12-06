// CVSS v3.0 / v3.1 base score calculator (FIRST specification, section 7).

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};
const PR = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } };
const REQUIRED = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];

export function parseVector(vector) {
  if (typeof vector !== 'string') return null;
  const parts = vector.trim().split('/');
  const head = parts.shift();
  const m = /^CVSS:(3\.[01])$/.exec(head || '');
  if (!m) return null;
  const metrics = {};
  for (const p of parts) {
    const [k, v] = p.split(':');
    if (!k || !v) return null;
    metrics[k] = v;
  }
  for (const k of REQUIRED) if (!(k in metrics)) return null;
  if (!(metrics.AV in W.AV) || !(metrics.AC in W.AC) || !(metrics.UI in W.UI)) return null;
  if (!(metrics.S in PR) || !(metrics.PR in PR.U)) return null;
  for (const k of ['C', 'I', 'A']) if (!(metrics[k] in W.CIA)) return null;
  return { version: m[1], metrics };
}

// Spec Appendix A roundup, avoids floating point surprises.
export function roundUp(x) {
  const i = Math.round(x * 100000);
  if (i % 10000 === 0) return i / 100000;
  return (Math.floor(i / 10000) + 1) / 10;
}

export function baseScore(vector) {
  const parsed = parseVector(vector);
  if (!parsed) return null;
  const m = parsed.metrics;
  const changed = m.S === 'C';
  const iss = 1 - (1 - W.CIA[m.C]) * (1 - W.CIA[m.I]) * (1 - W.CIA[m.A]);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * W.AV[m.AV] * W.AC[m.AC] * PR[m.S][m.PR] * W.UI[m.UI];
  if (impact <= 0) return 0;
  const raw = changed ? 1.08 * (impact + exploitability) : impact + exploitability;
  return roundUp(Math.min(raw, 10));
}

export function severityFromScore(score) {
  if (score == null || Number.isNaN(score)) return 'Unknown';
  if (score === 0) return 'None';
  if (score < 4) return 'Low';
  if (score < 7) return 'Medium';
  if (score < 9) return 'High';
  return 'Critical';
}

export function describeVector(vector) {
  const parsed = parseVector(vector);
  if (!parsed) return null;
  const m = parsed.metrics;
  const av = { N: 'network', A: 'adjacent network', L: 'local', P: 'physical' }[m.AV];
  const pr = { N: 'no privileges', L: 'low privileges', H: 'high privileges' }[m.PR];
  const ui = m.UI === 'N' ? 'no user interaction' : 'user interaction';
  return `Exploitable over ${av} with ${pr} and ${ui}${m.S === 'C' ? '; impact crosses a security boundary' : ''}.`;
}
