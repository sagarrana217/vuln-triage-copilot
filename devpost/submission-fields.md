# Devpost submission — field by field

Open https://codegeist2026.devpost.com → **Enter a submission** (or **My projects** → your draft).
Copy each block into the matching field. Items marked **YOU** need your own input or decision.

---

## Project overview

**Project name**
```
Vuln Triage Copilot
```

**Elevator pitch / tagline** (max 200 characters)
```
Turn a CVE in a Jira ticket into a scored, explained, deadline-backed decision, right inside the Jira issue.
```

**Thumbnail:** `devpost\promo\devpost_thumb.jpg` (1500x1000)

**Gallery images** — upload from `devpost\promo\`, in this order:
1. `devpost_thumb.jpg` — *Vuln Triage Copilot: CVE triage with context, right inside Jira*
2. `features_card.jpg` — *What it does*
3. `screenshot_1.jpg` — *Risk, priority and deadline in the issue*
4. `screenshot_2.jpg` — *Every point of the score is explained*
5. `screenshot_3.jpg` — *Advisories and context from your site*
6. `screenshot_4.jpg` — *Apply the triage in one click*
7. `screenshot_5.jpg` — *Context changes the answer*
8. `screenshot_6.jpg` — *A vulnerability backlog ordered by risk*

---

## Project details

**About the project** (Markdown) — paste sections from `devpost\writeup.md`, in this order:
Inspiration → What it does → How we built it → Challenges (**YOU**) → Accomplishments → What we learned (**YOU**) → What's next.

**Built with**
```
atlassian-forge, jira, confluence, rovo, javascript, react, osv, cisa-kev, cvss
```

**"Try it out" links**
- **YOU:** the Forge installation link (developer.atlassian.com → Console → Vuln Triage Copilot → Distribution → copy icon).
- GitHub repo: https://github.com/sagarrana217/vuln-triage-copilot

**Video demo link**
- **YOU:** the public YouTube link after you record and upload (script in `devpost\video-script.md`).

---

## Additional info (Codegeist questions — wording on the form may differ)

**Category**
```
Apps for Software Teams
```

**Bonus prize(s)** — **YOU decide.** The Rovo agent and MCP server are built and deployed but were not tested (the dev site has no Rovo). Safest: select none, or select one only if you can show it working.

**How does your project meet the main technology requirement?**
```
Vuln Triage Copilot is a Forge app (manifest.yml with Forge modules, Node.js 22 Forge runtime, UI Kit). It integrates with Jira through a jira:issuePanel, a jira:projectPage, an issue-created trigger, a daily scheduledTrigger and the Jira REST API (issue read/edit, issue properties, JQL search). It integrates with Confluence through the CQL search API to find runbooks. It also defines a rovo:agent with four Forge actions and a rovo:skill, and exposes the same actions through rovo:mcp. All code runs on Forge; app data is stored in Forge KVS and Jira issue properties.
```

**Installation link and testing instructions for judges**
```
Installation link: <PASTE LINK>

1. Open the link and install on a Jira Cloud site (Confluence optional, used for runbook search). Accept the requested Jira/Confluence permissions. The app calls only api.osv.dev and www.cisa.gov, sending only vulnerability ids and package names.
2. In any Jira project, create an issue:
   Summary: Log4j RCE in payments API
   Description: The internet-facing payments API bundles org.apache.logging.log4j:log4j-core:2.14.1 (CVE-2021-44228).
   Within a few seconds the issue gets the labels vuln-triage, vuln-critical and vuln-kev automatically.
3. On the issue, click the apps icon under the title and choose "Vuln Triage". Expect: Critical, risk 100/100, Known exploited, the reasons for the score, OSV advisories, and one recommended log4j-core upgrade that fixes all advisories found.
4. Press "Apply triage". The issue gets priority Highest, a due date from the SLA policy and an explanation comment.
5. Create a second issue: "Internal only admin tool uses lodash@4.17.20." It is scored lower (internal asset) with a longer deadline, and the advisories are found from the package version alone.
6. Open the project's "Vulnerability backlog" tab (it may be under "More") to see all items by risk with SLA status, and the "SLA policy" tab to change deadlines.
7. Optional, only on a site with Rovo: in Rovo chat choose "Vuln Triage Copilot" and ask "Triage <issue key>".
No configuration or API keys are needed.
```

**Country / eligibility questions** — individual, India, 18+, not excluded (**YOU** confirm on the form).

---

## Final step — YOU only
Tick the terms/rules checkbox and press **Submit**. Deadline: **Wed 23 Dec 2026, 01:30 IST** (Tue 22 Dec, 12:00 PT).
