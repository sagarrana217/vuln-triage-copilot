// Advisory data: OSV.dev (open source vulnerability DB) and the CISA Known
// Exploited Vulnerabilities catalogue, cached in Forge KVS.
import { fetch } from '@forge/api';
import { kvs } from '@forge/kvs';
import { createHash } from 'node:crypto';
import { normaliseOsv, stubVuln, dedupeVulns } from '../core/osv.js';

const OSV = 'https://api.osv.dev/v1';
const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const KEV_KEY = 'kev:catalog';
const OSV_TTL_MS = 12 * 60 * 60 * 1000;
const KEV_TTL_MS = 24 * 60 * 60 * 1000;

const cacheKey = (prefix, raw) => `${prefix}:${createHash('sha1').update(raw).digest('hex')}`;

async function cached(key, ttl, loader) {
  try {
    const hit = await kvs.get(key);
    if (hit && Date.now() - hit.at < ttl) return hit.value;
  } catch (e) {
    console.warn('kvs read failed', key, e.message);
  }
  const value = await loader();
  try {
    await kvs.set(key, { at: Date.now(), value });
  } catch (e) {
    console.warn('kvs write failed', key, e.message);
  }
  return value;
}

export async function refreshKev() {
  const res = await fetch(KEV_URL, { headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(`CISA KEV feed returned ${res.status}`);
  const json = await res.json();
  const ids = (json.vulnerabilities || []).map((v) => v.cveID.toUpperCase());
  const catalog = { at: Date.now(), version: json.catalogVersion || null, count: ids.length, ids };
  await kvs.set(KEV_KEY, catalog);
  return catalog;
}

export async function getKev({ allowFetch = true } = {}) {
  let catalog = null;
  try {
    catalog = await kvs.get(KEV_KEY);
  } catch (e) {
    console.warn('kev read failed', e.message);
  }
  if ((!catalog || Date.now() - catalog.at > KEV_TTL_MS) && allowFetch) {
    try {
      catalog = await refreshKev();
    } catch (e) {
      console.warn('kev refresh failed', e.message);
    }
  }
  return {
    set: new Set(catalog?.ids || []),
    version: catalog?.version || null,
    count: catalog?.count || 0,
    fetchedAt: catalog?.at || null,
  };
}

async function osvById(id) {
  return cached(cacheKey('osv-id', id), OSV_TTL_MS, async () => {
    const res = await fetch(`${OSV}/vulns/${encodeURIComponent(id)}`);
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`OSV ${id}: ${res.status}`);
    return normaliseOsv(await res.json());
  });
}

async function osvByPackage(pkg) {
  const raw = `${pkg.ecosystem}|${pkg.name}|${pkg.version}`;
  return cached(cacheKey('osv-pkg', raw), OSV_TTL_MS, async () => {
    const res = await fetch(`${OSV}/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ version: pkg.version, package: { name: pkg.name, ecosystem: pkg.ecosystem } }),
    });
    if (!res.ok) throw new Error(`OSV query ${raw}: ${res.status}`);
    const json = await res.json();
    return (json.vulns || []).slice(0, 10).map((r) => normaliseOsv(r)).filter(Boolean);
  });
}

// KEV status is applied after caching so a stale cached advisory still
// reflects today's catalogue.
function withKev(v, kevSet) {
  const ids = [v.id, ...(v.aliases || [])].map((s) => s.toUpperCase());
  return { ...v, kev: ids.some((i) => kevSet.has(i)) };
}

export async function lookupVulns({ ids = [], packages = [] }, kevSet) {
  const warnings = [];
  const idList = ids.slice(0, 8);
  const pkgList = packages.slice(0, 6);
  const [byId, byPkg] = await Promise.all([
    Promise.all(idList.map(async (id) => {
      try {
        return (await osvById(id)) || stubVuln(id);
      } catch (e) {
        warnings.push(`Could not reach OSV.dev for ${id}`);
        return stubVuln(id);
      }
    })),
    Promise.all(pkgList.map(async (p) => {
      try {
        return await osvByPackage(p);
      } catch (e) {
        warnings.push(`Could not reach OSV.dev for ${p.name}@${p.version}`);
        return [];
      }
    })),
  ]);
  const vulns = dedupeVulns([...byId, ...byPkg.flat()]).map((v) => withKev(v, kevSet));
  return { vulns: vulns.slice(0, 20), warnings };
}
