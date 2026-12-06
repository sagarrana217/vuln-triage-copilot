# Vuln Triage Copilot

![Vuln Triage Copilot](devpost/promo/devpost_thumb.jpg)

**Demo video (3 min):** https://youtu.be/_ucfSl8vjY4

A Forge app for Jira and Rovo that turns a vulnerability report into a clear decision: how urgent it is, why, who else is affected, and what to fix by when.

Built for **Codegeist 2026**, *Apps for Software Teams*. It also has a **Rovo agent with reusable actions and a skill**, and it exposes those actions as an **MCP server** (`rovo:mcp`).

## What it does

When someone writes a Jira issue that mentions a CVE (`CVE-2021-44228`), a GitHub advisory (`GHSA-…`), a CVSS 3.x vector, or a package with its version (`lodash@4.17.20`, `requests==2.19.1`, `org.apache.logging.log4j:log4j-core:2.14.1`, `pkg:npm/minimist@1.2.5`), the app:

1. **Extracts** every identifier, package and CWE from the summary, description and comments.
2. **Looks up advisories** on [OSV.dev](https://osv.dev) by id and by package version, so it finds vulnerabilities even when the reporter only named a package.
3. **Checks the CISA Known Exploited Vulnerabilities (KEV) catalogue**, which is refreshed daily and cached in Forge storage.
4. **Scores risk from 0 to 100.** It starts from a real CVSS 3.0/3.1 base-score calculation and adjusts it for known exploitation, exploit mentions, internet-facing or production exposure, internal-only assets and missing fixes. Every adjustment is listed, so the score can be explained.
5. **Sets an SLA.** The risk-based severity maps to a fix-by date using a policy the team can edit. KEV items are capped at 14 days by default.
6. **Finds context** across the site: other Jira issues that mention the same CVE or package (duplicates and earlier fixes) and Confluence pages that mention the CVE, CWE or package (runbooks).
7. **Applies the triage** in one click: labels, priority, due date and an explanation comment.

### Surfaces

| Surface | Module | Purpose |
|---|---|---|
| Issue panel "Vuln Triage" | `jira:issuePanel` (UI Kit) | Risk, reasons, advisories, fix advice, related issues, runbooks, Apply button |
| Project page "Vulnerability backlog" | `jira:projectPage` (UI Kit) | Open items ordered by risk with live SLA status; SLA policy settings; KEV refresh |
| Rovo agent "Vuln Triage Copilot" | `rovo:agent` + 4 `action`s + `rovo:skill` | Chat: "triage this issue", "is CVE-X exploited?", "what is overdue in SEC?" |
| MCP server | `rovo:mcp` | The same four actions as MCP tools for other agents |
| Auto-label on create | `trigger` `avi:jira:created:issue` | New issues that mention a vulnerability get labelled and scored |
| Daily watch | `scheduledTrigger` (day) | Refreshes KEV, escalates issues whose CVE was newly added to KEV, labels SLA breaches |

### Risk model

| Factor | Effect |
|---|---|
| CVSS base score (from the issue's own vector if present, otherwise the worst advisory) | score × 10 |
| No CVSS available | neutral 50 |
| In CISA KEV | +20 |
| Issue mentions exploitation ("public exploit", "exploited in the wild", …) | +10 |
| Asset looks exposed ("internet-facing", "production", "customer-facing", …) | +10 |
| Asset looks internal-only ("lab only", "not exposed", …) and not exposed | −15 |
| Advisories exist but none lists a fixed version | +5 |

Risk 90+ is Critical, 70+ High, 40+ Medium, otherwise Low. Default SLA: Critical 7 days, High 30, Medium 90, Low 180, KEV max 14.

## Install (judges and testers)

Use the installation link given on the Devpost submission, choose your Jira site (Confluence is optional and is used only for runbook search), and accept the requested permissions.

Then try it:

1. Create a Jira issue in any project, for example:
   > **Summary:** Log4j RCE in payments API
   > **Description:** The internet-facing payments API bundles org.apache.logging.log4j:log4j-core:2.14.1 (CVE-2021-44228).
2. Open the issue, click the apps icon under the title and choose **Vuln Triage**. You will see Critical, risk 100, Known exploited, and fix advice naming the lowest log4j-core version that fixes every advisory found.
3. Press **Apply triage**. Labels, priority, due date and a comment are added.
4. In the project tabs (under **More** if hidden) open **Vulnerability backlog** to see all triaged items and edit the SLA policy.
5. If your site has Rovo: open Rovo chat, pick the **Vuln Triage Copilot** agent and ask "Triage SEC-1" or "Should I worry about lodash@4.17.20?".

The app calls only two external hosts: `api.osv.dev` (advisories) and `www.cisa.gov` (KEV feed). No issue content is sent to them. Only identifiers and package names/versions are sent.

## Develop

Requirements: Node.js 22+, the Forge CLI (`npm install -g @forge/cli`), and an Atlassian developer site.

```powershell
npm install
npm test               # unit tests for extraction, CVSS, OSV parsing and risk/SLA logic
forge login            # you sign in yourself
forge register         # first time only: writes your app id into manifest.yml
forge deploy
forge install --site <your-site>.atlassian.net --product jira
```

### Layout

```
manifest.yml                 Forge modules, scopes, egress
src/core/                    pure logic (no Forge imports), unit tested
  extract.js                 CVE/GHSA/CWE/CVSS/package extraction, ADF → text
  cvss.js                    CVSS 3.x base score calculator
  osv.js                     OSV record normalisation and de-duplication
  risk.js                    risk score, severity, SLA, labels, fix advice
src/services/                Forge I/O
  advisories.js              OSV.dev + CISA KEV with KVS caching
  atlassian.js               Jira and Confluence REST
  engine.js                  analyse / apply / dashboard / background jobs
src/index.js                 resolvers, Rovo actions, triggers
src/frontend/                UI Kit issue panel and project page
src/prompts/prompt.md        Rovo agent instructions
rovo-skills/vuln-triage/     Rovo skill (SKILL.md)
test/                        node:test unit tests
```

## License

MIT, see [LICENSE](LICENSE).
