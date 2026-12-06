import React, { useEffect, useState, useCallback } from 'react';
import ForgeReconciler, {
  Box, Stack, Inline, Text, Heading, Strong, Lozenge, Button, ButtonGroup, SectionMessage, Spinner, Link,
  DynamicTable, Checkbox, Tag, TagGroup, ProgressBar, Code, xcss, useProductContext,
} from '@forge/react';
import { invoke } from '@forge/bridge';
import { SeverityLozenge, SlaLozenge, KevLozenge, daysText } from './shared.jsx';

const card = xcss({
  padding: 'space.150',
  borderColor: 'color.border',
  borderWidth: 'border.width',
  borderStyle: 'solid',
  borderRadius: 'border.radius.200',
});

function Section({ title, children }) {
  return (
    <Box xcss={card}>
      <Stack space="space.100">
        <Heading size="xsmall">{title}</Heading>
        {children}
      </Stack>
    </Box>
  );
}

function Header({ r }) {
  return (
    <Stack space="space.100">
      <Inline space="space.100" alignBlock="center" shouldWrap>
        <SeverityLozenge severity={r.severity} />
        {r.kev && <KevLozenge />}
        <SlaLozenge status={r.sla.status} />
        <Text>
          Recommended priority: <Strong>{r.priority}</Strong>
        </Text>
      </Inline>
      <Inline space="space.100" alignBlock="center">
        <Text>
          Risk <Strong>{r.risk.score}</Strong>/100
        </Text>
        <Box xcss={xcss({ flexGrow: 1 })}>
          <ProgressBar
            value={r.risk.score / 100}
            appearance={r.risk.score >= 70 ? 'default' : 'success'}
            ariaLabel="Risk score"
          />
        </Box>
      </Inline>
      <Text>
        Fix by <Strong>{r.sla.dueDate}</Strong> ({r.sla.days}-day SLA, {daysText(r.sla.daysLeft)})
      </Text>
    </Stack>
  );
}

function Findings({ r }) {
  return (
    <Section title="What was found">
      {r.ids.length > 0 && (
        <TagGroup>
          {r.ids.map((id) => (
            <Tag key={id} text={id} color="redLight" />
          ))}
        </TagGroup>
      )}
      {r.packages.length > 0 && (
        <TagGroup>
          {r.packages.map((p) => (
            <Tag key={`${p.ecosystem}${p.name}${p.version}`} text={`${p.name}@${p.version} (${p.ecosystem})`} color="blueLight" />
          ))}
        </TagGroup>
      )}
      {r.cwes.length > 0 && (
        <TagGroup>
          {r.cwes.map((c) => (
            <Tag key={c} text={c} color="purpleLight" />
          ))}
        </TagGroup>
      )}
      {r.cvssScore != null && (
        <Stack space="space.050">
          <Text>
            CVSS <Strong>{r.cvssScore.toFixed(1)}</Strong> ({r.cvssSeverity}) <Code>{r.cvssVector}</Code>
          </Text>
          {r.vectorSummary && <Text>{r.vectorSummary}</Text>}
        </Stack>
      )}
    </Section>
  );
}

function Why({ r }) {
  return (
    <Section title="Why this score">
      {r.risk.factors.map((f, i) => (
        <Inline key={i} space="space.100" alignBlock="center">
          <Lozenge appearance={f.delta > 0 && i > 0 ? 'removed' : f.delta < 0 ? 'success' : 'default'}>
            {i === 0 ? `${f.delta}` : `${f.delta > 0 ? '+' : ''}${f.delta}`}
          </Lozenge>
          <Text>{f.label}</Text>
        </Inline>
      ))}
    </Section>
  );
}

function Advisories({ vulns }) {
  if (!vulns.length) return null;
  const head = {
    cells: [
      { key: 'id', content: 'Advisory' },
      { key: 'cvss', content: 'CVSS' },
      { key: 'summary', content: 'Summary' },
    ],
  };
  const rows = vulns.slice(0, 6).map((v) => ({
    key: v.id,
    cells: [
      {
        key: 'id',
        content: (
          <Stack space="space.050">
            <Link href={`https://osv.dev/vulnerability/${v.id}`} openNewTab>
              {v.id}
            </Link>
            {v.kev && <KevLozenge />}
          </Stack>
        ),
      },
      { key: 'cvss', content: v.cvssScore != null ? v.cvssScore.toFixed(1) : '—' },
      { key: 'summary', content: v.summary || '—' },
    ],
  }));
  return (
    <Section title="Advisories (OSV.dev)">
      <DynamicTable head={head} rows={rows} />
    </Section>
  );
}

function Context({ related, runbooks }) {
  return (
    <Section title="Context from your site">
      <Text>
        <Strong>Related Jira issues</Strong>
      </Text>
      {related.length ? (
        related.map((i) => (
          <Inline key={i.key} space="space.100" alignBlock="center">
            <Link href={`/browse/${i.key}`}>{i.key}</Link>
            <Text>{i.summary}</Text>
            <Lozenge appearance={i.done ? 'success' : 'inprogress'}>{i.status}</Lozenge>
          </Inline>
        ))
      ) : (
        <Text>No other issues mention these identifiers.</Text>
      )}
      <Text>
        <Strong>Confluence runbooks</Strong>
      </Text>
      {!runbooks.available && <Text>Confluence is not available on this site.</Text>}
      {runbooks.available && !runbooks.pages.length && <Text>No pages mention these identifiers or weaknesses.</Text>}
      {runbooks.pages.map((pg, i) => (
        <Stack key={i} space="space.025">
          <Link href={pg.url} openNewTab>
            {pg.title}
          </Link>
          {pg.excerpt && <Text>{pg.excerpt}</Text>}
        </Stack>
      ))}
    </Section>
  );
}

function ApplyBox({ onApply, applying, applied }) {
  const [opts, setOpts] = useState({ setPriority: true, setDueDate: true, comment: true });
  const toggle = (k) => (e) => setOpts({ ...opts, [k]: e.target.checked });
  return (
    <Section title="Apply triage to this issue">
      <Checkbox label="Set priority" isChecked={opts.setPriority} onChange={toggle('setPriority')} />
      <Checkbox label="Set due date from SLA" isChecked={opts.setDueDate} onChange={toggle('setDueDate')} />
      <Checkbox label="Add an explanation comment" isChecked={opts.comment} onChange={toggle('comment')} />
      <Text>Labels (vuln-triage, severity, KEV) are always added.</Text>
      <ButtonGroup>
        <Button appearance="primary" isDisabled={applying} onClick={() => onApply(opts)}>
          {applying ? 'Applying…' : 'Apply triage'}
        </Button>
      </ButtonGroup>
      {applied && (
        <SectionMessage appearance={applied.warnings?.length ? 'warning' : 'success'} title="Triage applied">
          <Text>Updated: {applied.done.join(', ') || 'nothing'}.</Text>
          {applied.warnings?.map((w, i) => (
            <Text key={i}>{w}</Text>
          ))}
        </SectionMessage>
      )}
    </Section>
  );
}

function App() {
  const context = useProductContext();
  const issueKey = context?.extension?.issue?.key;
  const [state, setState] = useState({ loading: true });
  const [applying, setApplying] = useState(false);
  const [applied, setApplied] = useState(null);

  const load = useCallback(async () => {
    if (!issueKey) return;
    setState({ loading: true });
    const res = await invoke('analyse', { issueKey });
    setState(res.ok ? { loading: false, data: res.data } : { loading: false, error: res.error });
  }, [issueKey]);

  useEffect(() => {
    load();
  }, [load]);

  const apply = async (opts) => {
    setApplying(true);
    const res = await invoke('apply', { issueKey, ...opts });
    setApplying(false);
    setApplied(res.ok ? res.data : { done: [], warnings: [res.error] });
    if (res.ok) load();
  };

  if (!issueKey || state.loading) {
    return (
      <Inline space="space.100" alignBlock="center">
        <Spinner size="small" />
        <Text>Checking advisories…</Text>
      </Inline>
    );
  }
  if (state.error) {
    return (
      <SectionMessage appearance="error" title="Could not triage this issue">
        <Text>{state.error}</Text>
        <Button onClick={load}>Try again</Button>
      </SectionMessage>
    );
  }

  const { result: r, related, runbooks, warnings, kev } = state.data;
  if (!r.isVulnerability) {
    return (
      <SectionMessage appearance="information" title="No vulnerability found in this issue">
        <Text>
          Mention a CVE (CVE-2021-44228), a GitHub advisory (GHSA-…), a CVSS 3.x vector, or a package with its version
          (lodash@4.17.20, requests==2.19.1, group:artifact:1.2.3, pkg:npm/name@1.0.0) and press Re-analyse.
        </Text>
        <Button onClick={load}>Re-analyse</Button>
      </SectionMessage>
    );
  }

  return (
    <Stack space="space.200">
      <Header r={r} />
      {warnings?.length > 0 && (
        <SectionMessage appearance="warning">
          {warnings.map((w, i) => (
            <Text key={i}>{w}</Text>
          ))}
        </SectionMessage>
      )}
      {r.advice.length > 0 && (
        <SectionMessage appearance="information" title="Suggested fix">
          {r.advice.map((a, i) => (
            <Text key={i}>{a}</Text>
          ))}
        </SectionMessage>
      )}
      <Findings r={r} />
      <Why r={r} />
      <Advisories vulns={r.vulns} />
      <Context related={related} runbooks={runbooks} />
      <ApplyBox onApply={apply} applying={applying} applied={applied} />
      <Inline space="space.100" alignBlock="center" spread="space-between">
        <Text>
          KEV catalogue: {kev.count ? `${kev.count} entries` : 'not loaded'}
          {kev.version ? ` (v${kev.version})` : ''}
        </Text>
        <Button appearance="subtle" onClick={load}>
          Re-analyse
        </Button>
      </Inline>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
