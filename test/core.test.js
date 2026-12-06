import { test } from 'node:test';
import assert from 'node:assert/strict';
import { baseScore, severityFromScore, parseVector, describeVector } from '../src/core/cvss.js';
import { extractIds, extractPackages, extractCvssVectors, extractContextSignals, adfToText, extractAll } from '../src/core/extract.js';
import { triage, computeSla, computeRisk, mergePolicy } from '../src/core/risk.js';
import { normaliseOsv, dedupeVulns, stubVuln } from '../src/core/osv.js';

test('CVSS 3.1 base scores match the FIRST calculator', () => {
  const cases = [
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],
    ['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8],
    ['CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N', 5.9],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N', 6.5],
    ['CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', 1.6],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0],
  ];
  for (const [v, want] of cases) assert.equal(baseScore(v), want, v);
});

test('invalid vectors are rejected', () => {
  assert.equal(parseVector('CVSS:2.0/AV:N'), null);
  assert.equal(baseScore('CVSS:3.1/AV:N/AC:L'), null);
  assert.equal(baseScore('CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), null);
  assert.equal(baseScore(undefined), null);
});

test('severity bands', () => {
  assert.equal(severityFromScore(0), 'None');
  assert.equal(severityFromScore(3.9), 'Low');
  assert.equal(severityFromScore(4.0), 'Medium');
  assert.equal(severityFromScore(8.9), 'High');
  assert.equal(severityFromScore(9.0), 'Critical');
  assert.equal(severityFromScore(null), 'Unknown');
  assert.match(describeVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), /network.*no privileges.*boundary/);
});

test('extracts CVE, GHSA and CWE ids, deduplicated', () => {
  const ids = extractIds('Log4Shell cve-2021-44228 and CVE-2021-44228, GHSA-jfh8-c2jp-5v3q, see CWE-502 / cwe-917');
  assert.deepEqual(ids.cves, ['CVE-2021-44228']);
  assert.deepEqual(ids.ghsas, ['GHSA-jfh8-c2jp-5v3q']);
  assert.deepEqual(ids.cwes, ['CWE-502', 'CWE-917']);
});

test('extracts packages from npm, PyPI, Maven and purl syntax', () => {
  const text = [
    'Our api uses lodash@4.17.20 and @babel/traverse@7.22.0.',
    'Python: requests==2.19.1',
    'Java: org.apache.logging.log4j:log4j-core:2.14.1',
    'SBOM entry pkg:npm/minimist@1.2.5',
  ].join('\n');
  const pk = extractPackages(text).map((p) => `${p.ecosystem}|${p.name}|${p.version}`);
  assert.ok(pk.includes('npm|lodash|4.17.20'));
  assert.ok(pk.includes('npm|@babel/traverse|7.22.0'));
  assert.ok(pk.includes('PyPI|requests|2.19.1'));
  assert.ok(pk.includes('Maven|org.apache.logging.log4j:log4j-core|2.14.1'));
  assert.ok(pk.includes('npm|minimist|1.2.5'));
  assert.equal(pk.length, 5);
});

test('does not treat e-mail addresses as packages', () => {
  assert.deepEqual(extractPackages('mail security@example.com about it'), []);
});

test('extracts CVSS vectors and context signals', () => {
  assert.deepEqual(extractCvssVectors('Score: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H.'), [
    'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  ]);
  const s = extractContextSignals('The internet-facing login API. Public exploit available.');
  assert.deepEqual(s.exposedHints, ['internet-facing']);
  assert.deepEqual(s.exploitHints, ['public exploit', 'exploit available']);
});

test('ADF is flattened to text', () => {
  const adf = { type: 'doc', content: [
    { type: 'paragraph', content: [{ type: 'text', text: 'Found ' }, { type: 'text', text: 'CVE-2023-4863' }] },
    { type: 'codeBlock', content: [{ type: 'text', text: 'libwebp@1.3.1' }] },
  ] };
  const text = adfToText(adf);
  assert.match(text, /Found CVE-2023-4863/);
  assert.equal(extractAll(text).cves[0], 'CVE-2023-4863');
});

const OSV_GHSA = {
  id: 'GHSA-jfh8-c2jp-5v3q',
  aliases: ['CVE-2021-44228'],
  summary: 'Remote code injection in Log4j',
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' }],
  affected: [{ package: { ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core' },
    ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.0-beta9' }, { fixed: '2.15.0' }] }] }],
  database_specific: { cwe_ids: ['CWE-502', 'CWE-917'] },
  references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228' }],
};

test('normalises OSV records and marks KEV via aliases', () => {
  const v = normaliseOsv(OSV_GHSA, new Set(['CVE-2021-44228']));
  assert.equal(v.cvssScore, 10);
  assert.equal(v.kev, true);
  assert.deepEqual(v.fixed, [{ name: 'org.apache.logging.log4j:log4j-core', ecosystem: 'Maven', fixed: '2.15.0' }]);
  const dup = { ...v, id: 'CVE-2021-44228', aliases: ['GHSA-jfh8-c2jp-5v3q'] };
  assert.equal(dedupeVulns([v, dup]).length, 1);
  assert.equal(stubVuln('CVE-2099-0001').source, 'none');
});

test('full triage: Log4Shell on an internet-facing service', () => {
  const now = Date.parse('2026-12-06T00:00:00Z');
  const text = 'Prod API uses org.apache.logging.log4j:log4j-core:2.14.1 (CVE-2021-44228). It is internet-facing.';
  const res = triage({
    extraction: extractAll(text),
    vulns: [normaliseOsv(OSV_GHSA, new Set(['CVE-2021-44228']))],
    createdAt: '2026-12-01T00:00:00Z',
    now,
  });
  assert.equal(res.isVulnerability, true);
  assert.equal(res.cvssScore, 10);
  assert.equal(res.kev, true);
  assert.equal(res.risk.score, 100);
  assert.equal(res.severity, 'Critical');
  assert.equal(res.priority, 'Highest');
  assert.equal(res.sla.days, 7);
  assert.equal(res.sla.dueDate, '2026-12-08');
  assert.equal(res.sla.status, 'due-soon');
  assert.deepEqual(res.labels, ['vuln-triage', 'vuln-critical', 'vuln-kev']);
  assert.equal(res.advice[0], 'Upgrade org.apache.logging.log4j:log4j-core from 2.14.1 to 2.15.0 or later (Maven); this fixes the advisory found.');
});

test('local CVSS vector in the issue overrides advisory score; internal asset lowers risk', () => {
  const text = 'CVE-2021-44228 on a lab only box. Re-scored: CVSS:3.1/AV:A/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N';
  const res = triage({ extraction: extractAll(text), vulns: [normaliseOsv(OSV_GHSA)], now: Date.now() });
  assert.equal(res.cvssScore, 3.7);
  assert.equal(res.risk.score, 22);
  assert.equal(res.severity, 'Low');
  assert.equal(res.sla.days, 180);
});

test('SLA breach and KEV cap', () => {
  const now = Date.parse('2026-12-06T00:00:00Z');
  const sla = computeSla({ severity: 'High', kev: true, createdAt: '2026-11-01T00:00:00Z', now });
  assert.equal(sla.days, 14);
  assert.equal(sla.status, 'breached');
  const policy = mergePolicy({ slaDays: { High: 10 } });
  assert.equal(policy.slaDays.High, 10);
  assert.equal(policy.slaDays.Critical, 7);
});

test('no data gives a neutral, non-vulnerability result', () => {
  const res = triage({ extraction: extractAll('Fix the button colour'), vulns: [] });
  assert.equal(res.isVulnerability, false);
  assert.equal(computeRisk({ cvssScore: null, signals: {} }).score, 50);
});

test('version comparison and combined fix advice', async () => {
  const { compareVersions, fixAdvice } = await import('../src/core/risk.js');
  assert.equal(compareVersions('2.15.0', '2.14.1'), 1);
  assert.equal(compareVersions('2.0-beta9', '2.0'), -1);
  assert.equal(compareVersions('4.17.21', '4.17.21'), 0);
  assert.equal(compareVersions('1.10.0', '1.9.9'), 1);
  const pkg = [{ ecosystem: 'Maven', name: 'org.apache.logging.log4j:log4j-core', version: '2.14.1' }];
  const name = pkg[0].name;
  const vulns = [
    { fixed: [{ name, ecosystem: 'Maven', fixed: '2.12.2' }, { name, ecosystem: 'Maven', fixed: '2.15.0' }] },
    { fixed: [{ name, ecosystem: 'Maven', fixed: '2.3.1' }, { name, ecosystem: 'Maven', fixed: '2.16.0' }] },
    { fixed: [{ name, ecosystem: 'Maven', fixed: '2.17.1' }] },
  ];
  assert.deepEqual(fixAdvice(vulns, pkg), [
    'Upgrade org.apache.logging.log4j:log4j-core from 2.14.1 to 2.17.1 or later (Maven); this fixes all 3 advisories found.',
  ]);
});
