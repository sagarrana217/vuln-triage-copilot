# Vuln Triage Copilot — Devpost write-up (draft)

**Tagline:** Turn a CVE in a Jira ticket into a scored, explained, deadline-backed decision, right inside the Jira issue.

**Category:** Apps for Software Teams
**Bonus prizes:** <!-- DECIDE before submitting: the Rovo agent and MCP server modules are built and deployed, but were NOT tested because the development site has no Rovo. Only enter a bonus you can show working in the video. -->

## Inspiration

Security findings reach software teams as Jira issues: a scanner result, a bug-bounty report, a note that says "we use log4j 2.14". Before anyone can fix it, someone has to look the CVE up, read the CVSS vector, check if attackers are already using it, decide a priority, work out the deadline in the team's policy, and search for whether this was already reported or fixed somewhere else. That work is repetitive, slow and inconsistent between people. All of the context needed already exists, in public advisory databases and in the team's own Jira and Confluence.

## What it does

Vuln Triage Copilot reads a Jira issue and finds CVE ids, GitHub advisory ids, CVSS 3.x vectors, CWE ids and packages with versions (npm, PyPI, Maven and purl formats). It then:

- looks up each id and each package version on OSV.dev, so a ticket that only says `lodash@4.17.20` still gets its advisories;
- checks the CISA Known Exploited Vulnerabilities catalogue;
- computes a 0–100 risk score from a real CVSS base-score calculation, adjusted for known exploitation, exposure words in the ticket ("internet-facing", "production") and internal-only assets. Every adjustment is shown;
- maps risk to severity, Jira priority and an SLA fix-by date from an editable policy;
- finds other Jira issues that mention the same CVE or package, and Confluence pages (runbooks) that mention the CVE, CWE or package;
- works out the lowest version that fixes every advisory found and suggests that upgrade;
- applies the result in one click: labels, priority, due date and an explanation comment.

It works in five places:

1. **Issue panel**: the full triage with reasons and an Apply button.
2. **Project page**: a vulnerability backlog ordered by risk, with live SLA status (breached, due soon, on track) and the SLA policy editor.
3. **Rovo agent**: "Triage SEC-4", "Is CVE-2024-3094 exploited?", "What's overdue in SEC?". The agent uses four Forge actions and a Rovo skill, and it asks before changing anything. (Requires Rovo on the site. Not demonstrated in the video.)
4. **MCP server**: the same four actions exposed through `rovo:mcp`, so other agents can call them as tools.
5. **Background**: new issues that mention a vulnerability are labelled automatically. A daily job refreshes the KEV list, escalates any open issue whose CVE has just been added to KEV, and labels SLA breaches.

## How we built it

- Atlassian Forge, Node.js 22 runtime, UI Kit (`@forge/react`) for the issue panel and project page.
- Modules: `jira:issuePanel`, `jira:projectPage`, `rovo:agent`, `rovo:skill`, `rovo:mcp`, four `action`s, `trigger` (issue created), `scheduledTrigger` (daily).
- Jira REST v3 (issue read and edit, issue properties to store the triage result, `search/jql` for related issues and the backlog) and the Confluence CQL search API for runbooks.
- Forge KVS caches OSV results for 12 hours and the KEV catalogue for 24 hours, and stores the SLA policy.
- External calls go only to `api.osv.dev` and `www.cisa.gov`, and send only identifiers and package names. Issue text never leaves Atlassian.
- The scoring core (extraction, CVSS 3.x calculator, OSV parsing, risk and SLA rules) is plain JavaScript with no Forge imports, covered by unit tests. The CVSS calculator is checked against FIRST reference scores.

## How it meets the technology requirement

It is a Forge app (manifest + Forge modules) that integrates with Jira (issue panel, project page, triggers, REST APIs), Confluence (runbook search) and Rovo (agent, actions, skill, MCP server). It runs entirely on Forge.

## Challenges

<!-- TODO: user to fill in from their own experience, e.g. Forge setup, Rovo action design, scoring choices. -->

## Accomplishments

- A risk score that explains itself: each factor is shown in the panel and posted in the Jira comment.
- One set of actions serves the UI, the Rovo agent and MCP clients.
- Advisory lookup by package version, not only by CVE id.
- The daily KEV watch: when attackers start using a CVE in your backlog, the issue is re-prioritised without anyone having to spot the change.

## What we learned

<!-- TODO: user to fill in. -->

## What's next

- Read dependency data from Bitbucket repositories (package manifests) to find affected services automatically.
- Write triage results into the Teamwork Graph so other agents can reason across them.
- CVSS 4.0 support and EPSS (exploit prediction) as an extra factor.
- Publish on the Atlassian Marketplace.

## Testing instructions for judges

1. Install with the installation link: <!-- PASTE the link from developer.atlassian.com > Console > Vuln Triage Copilot > Distribution (copy icon) --> (Jira required; Confluence optional for runbook search). The app asks for Jira and Confluence access and calls only api.osv.dev and www.cisa.gov.
2. Create an issue: summary "Log4j RCE in payments API", description "The internet-facing payments API bundles org.apache.logging.log4j:log4j-core:2.14.1 (CVE-2021-44228)."
3. On the issue, click the apps icon under the title and choose **Vuln Triage** to open the panel. Expect: Critical, risk 100/100, Known exploited, and fix advice naming the log4j-core version that fixes all advisories found.
4. Press **Apply triage** and check the labels, priority, due date and comment.
5. Open **Vulnerability backlog** from the project tabs (it may be under **More**).
6. Optional, needs a site with Rovo: in Rovo chat choose **Vuln Triage Copilot** and ask "Triage <your issue key>" or "Should I worry about lodash@4.17.20?".

## Built with

atlassian-forge, jira, confluence, rovo, mcp, javascript, react, osv, cisa-kev, cvss
