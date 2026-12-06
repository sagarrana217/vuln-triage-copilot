# Demo video script (target 3:30, limit is under 5:00)

Record the screen of a Jira Cloud developer site with the app installed. Use your own voice or captions. No copyrighted music.

**Before recording, set up:**
- Project `SEC` with three issues:
  - SEC-1 "Log4j RCE in payments API": "The internet-facing payments API bundles org.apache.logging.log4j:log4j-core:2.14.1 (CVE-2021-44228)."
  - SEC-2 "Upgrade lodash in admin tool": "Internal only admin tool uses lodash@4.17.20."
  - SEC-3 "Scanner: XZ backdoor": "Build image contains CVE-2024-3094."
- To show an SLA breach: the test issues on thesagarrana were created on 6 Dec. If you record after 7 Dec, set the Critical SLA to 1 day on the SLA policy tab before recording, and set it back to 7 afterwards.
- A Confluence page "Runbook: Log4j / JNDI injection" that mentions CVE-2021-44228 and CWE-502.

---

**0:00–0:20 — Problem**
On screen: a raw Jira ticket with a CVE in it.
Say: "Security findings reach dev teams as Jira tickets. Before anyone fixes one, someone has to look up the CVE, read the CVSS vector, check if it's being exploited, pick a priority, work out the deadline and search for duplicates. Vuln Triage Copilot does that in seconds, inside Jira."

**0:20–1:20 — Issue panel (SEC-1)**
Open SEC-1 and open the Vuln Triage panel.
Say and point at:
- "It found the CVE and the Maven package with its version."
- "Critical, risk 100 out of 100, and it's in CISA's Known Exploited Vulnerabilities list."
- "Why this score: CVSS 10.0, plus 20 for known exploitation, plus 10 because the ticket says internet-facing. Every point is explained."
- "The fix: the lowest log4j-core version that closes all seven advisories, not only the famous one."
- "Context from our own site: a related ticket and the Confluence runbook for this exact weakness."

**1:20–1:50 — Apply**
Press Apply triage. Scroll to show labels, priority Highest, the due date, and the comment.
Say: "One click writes it back: labels, priority, a due date from our SLA policy, and a comment so the whole team sees the reasoning."

**1:50–2:10 — Contrast (SEC-2)**
Open SEC-2.
Say: "Same tool, different answer. This lodash issue is on an internal-only tool, so the risk is lowered and the deadline is longer. The ticket only named a package and version. The CVEs were found by looking up the version."

**2:10–2:40 — Project page**
Open Vulnerability backlog.
Say: "The project page shows every open vulnerability by risk, with live SLA status, including anything past its deadline." Switch to the SLA policy tab. "The team sets its own deadlines. Known-exploited items are capped at 14 days."

**2:40–3:20 — Rovo agent (SKIP unless Rovo is enabled on your site; if skipped, the video ends near 2:55)**
Open Rovo chat and select Vuln Triage Copilot.
- Type "What's overdue in SEC?" and show the answer.
- Type "Is CVE-2024-3094 known to be exploited?" and show the answer.
- Type "Triage SEC-2 and apply it." Show the agent asking for confirmation before it changes the issue.
Say: "The agent uses the same four Forge actions as the UI, with a reusable Rovo skill. They're also exposed as an MCP server, so other agents can use them as tools."

**3:20–3:35 — Background and close**
Say: "New tickets that mention a vulnerability are labelled automatically, and a daily job escalates any open issue whose CVE has just been added to the exploited list. Vuln Triage Copilot: context-aware vulnerability triage on Forge, for Jira, Confluence and Rovo."
