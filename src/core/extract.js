// Pulls vulnerability identifiers, CVSS vectors and package references out of
// free text (Jira summary, description, comments). Pure functions, no I/O.

const CVE_RE = /\bCVE-\d{4}-\d{4,7}\b/gi;
const GHSA_RE = /\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b/gi;
const CWE_RE = /\bCWE-\d{1,4}\b/gi;
const CVSS3_RE = /CVSS:3\.[01]\/(?:[A-Z]{1,2}:[A-Z](?:\/|\b))+/g;
const PURL_RE = /\bpkg:(npm|pypi|maven|golang|nuget|gem|cargo|composer)\/([^\s@"'<>]+)@([^\s"'<>?#]+)/gi;
const PYPI_RE = /\b([A-Za-z0-9][A-Za-z0-9._-]{0,80})==(\d[\w.+!-]*)/g;
const NPM_RE = /(?:^|[\s(,;:"'`])((?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]{0,80})@(\d+\.\d+[\w.+-]*)/gi;
const MAVEN_RE = /\b([a-z][\w.-]*\.[\w.-]+):([A-Za-z][\w.-]*):(\d+(?:\.\d+)+[\w.-]*)\b/g;

const PURL_ECOSYSTEM = {
  npm: 'npm', pypi: 'PyPI', maven: 'Maven', golang: 'Go', nuget: 'NuGet',
  gem: 'RubyGems', cargo: 'crates.io', composer: 'Packagist',
};

const EXPLOIT_HINTS = [
  'exploited in the wild', 'actively exploited', 'public exploit', 'exploit available',
  'proof of concept', 'poc available', 'metasploit', 'known exploited', 'ransomware',
];
const EXPOSED_HINTS = [
  'internet-facing', 'internet facing', 'public-facing', 'public facing', 'exposed to the internet',
  'production', 'prod ', 'customer-facing', 'customer facing', 'dmz', 'publicly accessible',
];
const INTERNAL_HINTS = [
  'internal only', 'not exposed', 'dev only', 'test environment', 'staging only', 'air-gapped', 'lab only',
];

function uniqUpper(list) {
  return [...new Set(list.map((s) => s.toUpperCase()))];
}

export function extractIds(text = '') {
  return {
    cves: uniqUpper(text.match(CVE_RE) || []),
    ghsas: [...new Set((text.match(GHSA_RE) || []).map((g) => 'GHSA' + g.slice(4).toLowerCase()))],
    cwes: uniqUpper(text.match(CWE_RE) || []),
  };
}

export function extractCvssVectors(text = '') {
  return [...new Set((text.match(CVSS3_RE) || []).map((v) => v.replace(/\/$/, '')))];
}

export function extractPackages(text = '') {
  const found = new Map();
  const add = (ecosystem, name, rawVersion) => {
    const version = rawVersion.replace(/[.,;:)\]-]+$/, '');
    const key = `${ecosystem}:${name.toLowerCase()}@${version}`;
    if (!found.has(key)) found.set(key, { ecosystem, name, version });
  };

  for (const m of text.matchAll(PURL_RE)) {
    const eco = PURL_ECOSYSTEM[m[1].toLowerCase()];
    let name = decodeURIComponent(m[2]);
    if (eco === 'Maven') name = name.replace('/', ':');
    add(eco, name, m[3]);
  }
  const withoutPurls = text.replace(PURL_RE, ' ');
  for (const m of withoutPurls.matchAll(MAVEN_RE)) add('Maven', `${m[1]}:${m[2]}`, m[3]);
  const withoutMaven = withoutPurls.replace(MAVEN_RE, ' ');
  for (const m of withoutMaven.matchAll(PYPI_RE)) add('PyPI', m[1], m[2]);
  for (const m of withoutMaven.matchAll(NPM_RE)) {
    // Skip things that look like e-mail addresses or CVE-like tokens.
    if (/^(cve|ghsa|cwe)$/i.test(m[1])) continue;
    add('npm', m[1], m[2]);
  }
  return [...found.values()];
}

function hasAny(lower, hints) {
  return hints.filter((h) => lower.includes(h));
}

export function extractContextSignals(text = '') {
  const lower = ` ${text.toLowerCase()} `;
  return {
    exploitHints: hasAny(lower, EXPLOIT_HINTS),
    exposedHints: hasAny(lower, EXPOSED_HINTS),
    internalHints: hasAny(lower, INTERNAL_HINTS),
  };
}

export function extractAll(text = '') {
  return {
    ...extractIds(text),
    vectors: extractCvssVectors(text),
    packages: extractPackages(text),
    signals: extractContextSignals(text),
  };
}

// Atlassian Document Format -> plain text (Jira Cloud REST v3 returns ADF).
export function adfToText(node) {
  if (node == null) return '';
  if (typeof node === 'string') return node;
  if (Array.isArray(node)) return node.map(adfToText).join('');
  let out = '';
  if (node.type === 'text') out += node.text || '';
  if (node.type === 'inlineCard' || node.type === 'blockCard') out += ` ${node.attrs?.url || ''} `;
  if (node.type === 'hardBreak') out += '\n';
  if (Array.isArray(node.content)) out += node.content.map(adfToText).join('');
  const block = ['paragraph', 'heading', 'listItem', 'codeBlock', 'blockquote', 'tableRow', 'panel'];
  if (block.includes(node.type)) out += '\n';
  if (node.type === 'tableCell' || node.type === 'tableHeader') out += ' ';
  return out;
}
