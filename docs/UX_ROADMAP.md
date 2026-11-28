# User experience roadmap

## Goal

Help a first-time user get from installation to a useful, trustworthy audit report with fewer setup decisions and less translation of technical output.

## Phases

### 1. Onboarding and first audit — implemented in this branch

- Show whether the local bridge and browser extension are ready.
- Give a plain-language next step for each setup state.
- Offer a guided first audit with a small set of safe presets.
- Preview proposed journeys and any data-changing steps before they run.
- Use `doctor --format text` for readable connection checks, `quickstart` for safe starter plans, and `preview` to review a plan before running it.
- Require an explicit flag before a quickstart plan can target a private network.

**Success measures:** setup completion rate, time to first report, and fewer runs blocked by connection setup.

**Delivered:** plain-text `doctor` guidance, extension connection checklist, two non-interactive starter presets, and a read-only plan preview that masks fill values and redacts sensitive URLs.

**Follow-up delivered:** the packaged skill now guides a first-time user from readiness and scope selection through plan review, run recovery, cleanup, and report handoff.

### 2. Live run progress and recovery — implemented in this branch

- Show pages, states, viewports and checks completed, with the current blocker and remaining limits.
- Make pause, manual sign-in, resume and cleanup states easy to understand.
- Keep uncertain browser actions clearly marked so users know to inspect the page before continuing.
- Expose current progress, captured states, journey cursors, blockers, and suggested next steps through `audit_status`.
- Add `chromium-audit status RUN_ID --watch` for readable progress updates and Ctrl+C-safe watch exit.

**Success measures:** fewer abandoned runs and fewer repeated setup or recovery questions.

### 3. Findings people can act on — implemented in this branch

- Lead with a short summary and prioritized findings.
- For each finding, show evidence, reproduction steps, expected and actual behavior, and a practical next step.
- Distinguish automated checks, observed failures and items that need human review.
- Export a concise `summary.md` and portable `findings.json` alongside the detailed report.
- Add an offline `report.html` that joins the summary, findings, linked evidence, check coverage, human-review recommendations, and limitations.

**Success measures:** users can reproduce findings and report which recommendations were useful.

### 4. Repeat audits and sharing — first iteration implemented in this branch

- Make the before/after comparison easy to read and link each change to matching evidence.
- Provide a concise stakeholder report and a detailed engineering report from the same evidence.
- Export tracker-friendly findings without local evidence paths and create copy/paste-ready issue drafts, with a privacy review reminder.
- List recent runs with `chromium-audit runs` to make existing audits easier to find before comparing them.
- Direct issue-tracker or pull-request posting remains a follow-up once a provider and authentication flow are selected.

**Success measures:** repeat-audit rate, findings resolved between runs and report sharing by intended audiences.

## Product guardrails

- Keep the browser connection local and do not ask users to share passwords in chat.
- Preview data-changing journeys and require explicit cleanup before they run.
- Never replay an uncertain action automatically.
- State what was checked and what remains outside the audit's coverage.
- Treat success metrics as product feedback, not as proof that an audit is complete or correct.
