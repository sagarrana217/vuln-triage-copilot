import React, { useEffect, useState, useCallback } from 'react';
import ForgeReconciler, {
  Box, Stack, Inline, Text, Heading, Strong, Button, SectionMessage, Spinner, Link, DynamicTable,
  Tabs, TabList, Tab, TabPanel, Textfield, Label, Toggle, xcss, useProductContext,
} from '@forge/react';
import { invoke } from '@forge/bridge';
import { SeverityLozenge, SlaLozenge, KevLozenge, daysText } from './shared.jsx';

const statBox = xcss({
  padding: 'space.150',
  borderRadius: 'border.radius.200',
  backgroundColor: 'color.background.neutral',
  minWidth: '130px',
});

function Stat({ label, value }) {
  return (
    <Box xcss={statBox}>
      <Stack space="space.050">
        <Heading size="large">{String(value)}</Heading>
        <Text>{label}</Text>
      </Stack>
    </Box>
  );
}

function Backlog({ data, reload }) {
  const head = {
    cells: [
      { key: 'issue', content: 'Issue', isSortable: true },
      { key: 'id', content: 'Vulnerability' },
      { key: 'risk', content: 'Risk', isSortable: true },
      { key: 'sev', content: 'Severity' },
      { key: 'due', content: 'Due', isSortable: true },
      { key: 'sla', content: 'SLA' },
      { key: 'owner', content: 'Assignee' },
    ],
  };
  const rows = data.rows.map((r) => ({
    key: r.key,
    cells: [
      {
        key: r.key,
        content: (
          <Stack space="space.025">
            <Link href={`/browse/${r.key}`}>{r.key}</Link>
            <Text>{r.summary}</Text>
          </Stack>
        ),
      },
      {
        key: r.primaryId,
        content: (
          <Stack space="space.050">
            <Text>{r.primaryId}</Text>
            {r.kev && <KevLozenge />}
          </Stack>
        ),
      },
      { key: r.riskScore ?? -1, content: r.riskScore != null ? `${r.riskScore}` : '—' },
      { key: r.severity, content: <SeverityLozenge severity={r.severity} bold={false} /> },
      { key: r.dueDate || '9999', content: r.dueDate ? `${r.dueDate}${r.done ? '' : ` · ${daysText(r.daysLeft)}`}` : '—' },
      { key: r.slaStatus, content: <SlaLozenge status={r.slaStatus} /> },
      { key: r.assignee, content: r.assignee },
    ],
  }));
  const t = data.totals;
  return (
    <Stack space="space.200">
      <Inline space="space.150" shouldWrap>
        <Stat label="Open vulnerabilities" value={t.open} />
        <Stat label="SLA breached" value={t.breached} />
        <Stat label="Due in 3 days" value={t.dueSoon} />
        <Stat label="Known exploited" value={t.kev} />
        <Stat label="Critical" value={t.critical} />
      </Inline>
      {t.breached > 0 && (
        <SectionMessage appearance="error" title={`${t.breached} item(s) are past their fix-by date`}>
          <Text>They are at the top of the list. The daily check also labels them vuln-sla-breached.</Text>
        </SectionMessage>
      )}
      <DynamicTable
        head={head}
        rows={rows}
        rowsPerPage={20}
        emptyView="No issues are labelled vuln-triage yet. Create an issue that mentions a CVE or a vulnerable package and it will appear here."
      />
      <Inline>
        <Button onClick={reload}>Refresh</Button>
      </Inline>
    </Stack>
  );
}

function Policy({ policy, onSaved }) {
  const [form, setForm] = useState({
    Critical: String(policy.slaDays.Critical),
    High: String(policy.slaDays.High),
    Medium: String(policy.slaDays.Medium),
    Low: String(policy.slaDays.Low),
    kev: String(policy.kevSlaDays),
    autoLabel: policy.autoLabel !== false,
  });
  const [msg, setMsg] = useState(null);
  const [kevMsg, setKevMsg] = useState(null);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });

  const save = async () => {
    const res = await invoke('savePolicy', {
      policy: {
        slaDays: { Critical: form.Critical, High: form.High, Medium: form.Medium, Low: form.Low },
        kevSlaDays: form.kev,
        autoLabel: form.autoLabel,
      },
    });
    setMsg(res.ok ? { ok: true, text: 'Policy saved. New triage results use it straight away.' } : { ok: false, text: res.error });
    if (res.ok) onSaved();
  };

  const refresh = async () => {
    setKevMsg({ ok: true, text: 'Downloading the CISA catalogue…' });
    const res = await invoke('refreshKev');
    setKevMsg(
      res.ok
        ? { ok: true, text: `Loaded ${res.data.count} known exploited vulnerabilities (catalogue v${res.data.version}).` }
        : { ok: false, text: res.error },
    );
  };

  const field = (k, label) => (
    <Box xcss={xcss({ width: '160px' })}>
      <Label labelFor={`f-${k}`}>{label}</Label>
      <Textfield id={`f-${k}`} type="number" value={form[k]} onChange={set(k)} />
    </Box>
  );

  return (
    <Stack space="space.200">
      <Text>
        Fix-by deadlines in days, counted from when the issue was created. The severity used is the risk-based severity, so
        exposure and active exploitation can move an issue into a shorter window.
      </Text>
      <Inline space="space.150" shouldWrap>
        {field('Critical', 'Critical')}
        {field('High', 'High')}
        {field('Medium', 'Medium')}
        {field('Low', 'Low')}
        {field('kev', 'Known exploited (cap)')}
      </Inline>
      <Inline space="space.100" alignBlock="center">
        <Toggle
          id="auto-label"
          isChecked={form.autoLabel}
          onChange={() => setForm({ ...form, autoLabel: !form.autoLabel })}
        />
        <Label labelFor="auto-label">Label and score new issues that mention a vulnerability automatically</Label>
      </Inline>
      <Inline space="space.100">
        <Button appearance="primary" onClick={save}>
          Save policy
        </Button>
        <Button onClick={refresh}>Refresh KEV catalogue now</Button>
      </Inline>
      {msg && <SectionMessage appearance={msg.ok ? 'success' : 'error'}><Text>{msg.text}</Text></SectionMessage>}
      {kevMsg && <SectionMessage appearance={kevMsg.ok ? 'information' : 'error'}><Text>{kevMsg.text}</Text></SectionMessage>}
    </Stack>
  );
}

function App() {
  const context = useProductContext();
  const projectKey = context?.extension?.project?.key;
  const [state, setState] = useState({ loading: true });

  const load = useCallback(async () => {
    if (!projectKey) return;
    setState((s) => ({ ...s, loading: true }));
    const res = await invoke('dashboard', { projectKey });
    setState(res.ok ? { loading: false, data: res.data } : { loading: false, error: res.error });
  }, [projectKey]);

  useEffect(() => {
    load();
  }, [load]);

  if (!projectKey || (state.loading && !state.data)) {
    return (
      <Inline space="space.100" alignBlock="center">
        <Spinner />
        <Text>Loading vulnerability backlog…</Text>
      </Inline>
    );
  }
  if (state.error) {
    return (
      <SectionMessage appearance="error" title="Could not load the backlog">
        <Text>{state.error}</Text>
      </SectionMessage>
    );
  }
  return (
    <Stack space="space.200">
      <Heading size="medium">Vulnerability backlog · {projectKey}</Heading>
      <Text>
        Issues labelled <Strong>vuln-triage</Strong>, ordered by open first, then risk. Deadlines are recalculated live
        from the current SLA policy.
      </Text>
      <Tabs id="vtc-tabs">
        <TabList>
          <Tab>Backlog</Tab>
          <Tab>SLA policy</Tab>
        </TabList>
        <TabPanel>
          <Box xcss={xcss({ paddingTop: 'space.200', width: '100%' })}>
            <Backlog data={state.data} reload={load} />
          </Box>
        </TabPanel>
        <TabPanel>
          <Box xcss={xcss({ paddingTop: 'space.200' })}>
            <Policy policy={state.data.policy} onSaved={load} />
          </Box>
        </TabPanel>
      </Tabs>
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
