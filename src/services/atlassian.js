// Jira and Confluence REST calls. `who` is 'user' (respects the viewer's
// permissions) or 'app' (triggers and scheduled jobs).
import api, { route } from '@forge/api';
import { adfToText } from '../core/extract.js';

export const PROPERTY_KEY = 'vulnTriage';
export const TRIAGE_COMMENT_MARKER = 'Triage by Vuln Triage Copilot';
const actor = (who) => (who === 'app' ? api.asApp() : api.asUser());

async function json(res, what) {
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`${what} failed (${res.status}) ${body.slice(0, 200)}`);
  }
  const text = res.status === 204 ? '' : await res.text();
  return text ? JSON.parse(text) : null;
}

export async function getIssue(issueKey, who = 'user') {
  const res = await actor(who).requestJira(
    route`/rest/api/3/issue/${issueKey}?fields=summary,description,created,labels,priority,duedate,status,project,comment&properties=${PROPERTY_KEY}`,
  );
  const issue = await json(res, `Read issue ${issueKey}`);
  const f = issue.fields;
  // Skip the app's own triage comments so a re-analysis does not score its
  // own explanation as new evidence.
  const comments = (f.comment?.comments || [])
    .slice(-20)
    .map((c) => adfToText(c.body))
    .filter((t) => !t.startsWith(TRIAGE_COMMENT_MARKER))
    .join('\n');
  return {
    key: issue.key,
    id: issue.id,
    summary: f.summary || '',
    text: [f.summary, adfToText(f.description), comments].join('\n'),
    created: f.created,
    labels: f.labels || [],
    priority: f.priority?.name || null,
    dueDate: f.duedate || null,
    status: f.status?.name || null,
    statusCategory: f.status?.statusCategory?.key || null,
    projectKey: f.project?.key || null,
    stored: issue.properties?.[PROPERTY_KEY] || null,
  };
}

const quote = (s) => `"\\"${String(s).replace(/["\\]/g, '')}\\""`;

export async function searchJira(jql, { who = 'user', fields = ['summary', 'status'], max = 10, properties } = {}) {
  const body = { jql, fields, maxResults: max };
  if (properties) body.properties = properties;
  const res = await actor(who).requestJira(route`/rest/api/3/search/jql`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await json(res, 'Jira search');
  return data.issues || [];
}

export async function findRelatedIssues(issueKey, terms, who = 'user') {
  const list = terms.filter(Boolean).slice(0, 6);
  if (!list.length) return [];
  const jql = `(${list.map((t) => `text ~ ${quote(t)}`).join(' OR ')}) AND key != ${issueKey} ORDER BY created DESC`;
  try {
    const issues = await searchJira(jql, { who, max: 8 });
    return issues.map((i) => ({
      key: i.key,
      summary: i.fields?.summary,
      status: i.fields?.status?.name,
      done: i.fields?.status?.statusCategory?.key === 'done',
    }));
  } catch (e) {
    console.warn('related search failed', e.message);
    return [];
  }
}

export async function findRunbooks(terms, who = 'user') {
  const list = terms.filter(Boolean).slice(0, 6);
  if (!list.length) return { pages: [], available: true };
  const cql = `type = page AND (${list.map((t) => `text ~ ${quote(t)}`).join(' OR ')}) ORDER BY lastmodified DESC`;
  try {
    const res = await actor(who).requestConfluence(route`/wiki/rest/api/search?cql=${cql}&limit=6`);
    if (res.status === 404) return { pages: [], available: false };
    const data = await json(res, 'Confluence search');
    return {
      available: true,
      pages: (data.results || []).map((r) => ({
        title: r.content?.title || r.title,
        url: r.url ? `/wiki${r.url}` : null,
        space: r.resultGlobalContainer?.title || null,
        excerpt: (r.excerpt || '').replace(/@@@(end)?hl@@@/g, '').slice(0, 200),
      })),
    };
  } catch (e) {
    console.warn('confluence search failed', e.message);
    return { pages: [], available: false };
  }
}

export async function setIssueProperty(issueKey, value, who = 'user') {
  const res = await actor(who).requestJira(route`/rest/api/3/issue/${issueKey}/properties/${PROPERTY_KEY}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(value),
  });
  await json(res, 'Save triage property');
}

async function editIssue(issueKey, payload, who) {
  const res = await actor(who).requestJira(route`/rest/api/3/issue/${issueKey}?notifyUsers=false`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  await json(res, 'Edit issue');
}

export async function addComment(issueKey, adf, who = 'user') {
  const res = await actor(who).requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ body: adf }),
  });
  return json(res, 'Add comment');
}

// Each change is applied on its own so one field missing from the edit
// screen (often the due date) does not block the others.
export async function applyChanges(issueKey, { labels, removeLabels = [], priority, dueDate }, who = 'user') {
  const done = [];
  const warnings = [];
  const attempt = async (label, payload) => {
    try {
      await editIssue(issueKey, payload, who);
      done.push(label);
    } catch (e) {
      warnings.push(`${label}: ${e.message.split('(')[0].trim()}`);
    }
  };
  if (labels?.length || removeLabels.length) {
    await attempt('labels', {
      update: { labels: [...labels.map((l) => ({ add: l })), ...removeLabels.map((l) => ({ remove: l }))] },
    });
  }
  if (priority) await attempt('priority', { fields: { priority: { name: priority } } });
  if (dueDate) await attempt('due date', { fields: { duedate: dueDate } });
  return { done, warnings };
}
