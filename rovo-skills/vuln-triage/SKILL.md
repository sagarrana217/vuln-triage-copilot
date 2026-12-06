---
name: vuln-triage
description: Triage a security vulnerability reported in Jira. Use when a user asks how urgent a CVE, GHSA advisory or vulnerable package is, wants a Jira issue scored and prioritised, or needs a list of vulnerability issues that are past their fix-by date.
---

# Vulnerability triage

Use this skill to turn a vulnerability report into a clear, evidence-based decision.

## Tools

- `vtc-analyse-issue` reads one Jira issue (input `issueKey`). It returns the identifiers found, CVSS score and vector, whether the vulnerability is in the CISA Known Exploited Vulnerabilities (KEV) catalogue, a risk score from 0 to 100 with the factors behind it, severity, recommended priority, SLA due date, fix advice, related Jira issues and Confluence runbooks.
- `vtc-apply-triage` writes that result to the issue (input `issueKey`, optional `addComment`). It adds labels, sets priority and due date and posts a comment. Only use it after the user agrees.
- `vtc-lookup-vulnerability` looks up a CVE id, GHSA id or package with version (input `query`) without needing a Jira issue.
- `vtc-sla-report` lists open vulnerability issues in a project (input `projectKey`) with their SLA status.

## Steps

1. Identify what the user is asking about: one issue, one vulnerability or package, or a whole project.
2. Call the matching read tool: `vtc-analyse-issue`, `vtc-lookup-vulnerability` or `vtc-sla-report`.
3. Summarise: severity, risk score, priority, due date. Then the reasons, the fix, and related context.
4. Offer to apply the triage. Call `vtc-apply-triage` only when the user says yes.

## Rules

- Never invent scores, exploitation status or fixed versions. If a tool returns no data, say so.
- Mention CISA KEV status whenever it is true. It means the flaw is being exploited in real attacks.
- Do not describe how to exploit a vulnerability.
