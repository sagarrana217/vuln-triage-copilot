import React from 'react';
import { Lozenge } from '@forge/react';

export const SEVERITY_APPEARANCE = {
  Critical: 'removed',
  High: 'moved',
  Medium: 'inprogress',
  Low: 'success',
  Unknown: 'default',
  None: 'default',
};

export const SLA_APPEARANCE = {
  breached: 'removed',
  'due-soon': 'moved',
  'on-track': 'success',
  done: 'default',
  unknown: 'default',
};

export const SLA_TEXT = {
  breached: 'SLA breached',
  'due-soon': 'Due soon',
  'on-track': 'On track',
  done: 'Done',
  unknown: 'Not scored',
};

export function SeverityLozenge({ severity, bold = true }) {
  return (
    <Lozenge appearance={SEVERITY_APPEARANCE[severity] || 'default'} isBold={bold}>
      {severity}
    </Lozenge>
  );
}

export function SlaLozenge({ status }) {
  return <Lozenge appearance={SLA_APPEARANCE[status] || 'default'}>{SLA_TEXT[status] || status}</Lozenge>;
}

export function KevLozenge() {
  return (
    <Lozenge appearance="removed" isBold>
      Known exploited
    </Lozenge>
  );
}

export function daysText(daysLeft) {
  if (daysLeft == null) return '';
  if (daysLeft < 0) return `${-daysLeft} day${daysLeft === -1 ? '' : 's'} overdue`;
  if (daysLeft === 0) return 'due today';
  return `${daysLeft} day${daysLeft === 1 ? '' : 's'} left`;
}
