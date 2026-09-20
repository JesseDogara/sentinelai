# SentinelAI — Learning & Development Journal

## Resume here

Journal updated through September 20, 2026.

**Last documented learning point:** Day 2, Python data types. The journal introduced strings, integers, floats, booleans and `type()`. Completion of the mini challenge has not yet been recorded.

**Next time:** finish that existing mini challenge, then continue to conditional statements with `if`. There is no need to jump ahead to the newest scanner modules.

The development milestones below record what was built and the checks reported at the time. They do not mark the corresponding concepts as personally mastered. Personal learning can continue at its own pace.

## Project Overview

**Project Name:** SentinelAI

**Project Type:** Security Assessment & Reporting Learning Project

**Objective:**
Build a web security assessment platform that can perform authorized security checks, organize findings, assess risk, and eventually use AI to assist with vulnerability explanations, remediation recommendations, and security report generation.

---

# Phase 1 — Foundations

## Day 1 — Development Environment & First Python Program

### What I learned

- Python files use the `.py` extension.
- VS Code can be used to write and run Python programs.
- The `print()` function displays information in the terminal.
- Variables allow information to be stored and reused.

### What I did

I verified that Python was installed.

**Python version:** Python 3.9.6

I created the SentinelAI project folder and opened it manually in VS Code.

I created `main.py` and ran:

```python
print("Hello, SentinelAI!")
```

### Result

The terminal displayed:

```text
Hello, SentinelAI!
```

I also practiced variables with:

```python
name = "Jesse"
print("Hello, " + name)
```

and a security-related example.

### Challenge

The `code .` command did not automatically open the folder in VS Code.

### Resolution

I opened the folder manually through VS Code and continued successfully.

---

## Day 2 — Python Data Types

### Concepts introduced

- String (`str`)
- Integer (`int`)
- Float (`float`)
- Boolean (`bool`)
- `type()` function

### Cybersecurity connection

SentinelAI will use different data types for values such as:

```python
target = "OWASP Juice Shop"
port = 443
is_https = True
risk_score = 7.5
```

### Next learning task

Complete the mini challenge using variables for:

- Name
- Age
- Country
- Whether currently learning cybersecurity
- A chosen security score

After that, continue to Python conditional statements (`if`).

---

## September 8, 2026 — API Security Scanner milestone

### What changed

Added `api_scanner.py` alongside the original website scanner. The dashboard now
selects Website or API, routes to the corresponding scanner, and labels history.
New results can be reopened. SQLite gains columns through an additive, repeatable
migration, preserving old website records. API scans show observations rather
than applying a website-oriented score to APIs.

### Concepts introduced

- A GET request reads one endpoint; it does not assess an entire API.
- 2xx means success, 3xx may redirect, 401 relates to authentication, 403 means
  refusal, and 429 indicates too many requests. These do not explain every policy.
- Content-Type describes the response media type. HTTPS protects transport.
- CORS controls browser access. A response header alone does not prove a policy
  is safe, and this scanner does not send Origin or OPTIONS requests.
- Rate-limit headers advertise information; observing them does not test enforcement.
- Context matters: public endpoints may return 200 without credentials, and
  browser security headers do not apply equally to every API.
- Modular functions, request timeouts, resource cleanup, input validation, query
  redaction, JSON serialization, SQLite migration, and local regression tests.

### Verification approach

Local HTTP fixtures cover 200, 401, 403, 302, 429 and 500. Tests check that redirects
produce only one request, no Authorization header is sent, query secrets are not
saved, invalid input and network failures are handled, old history survives
migration, and both Website and API routes save and display results.

### What to learn next

1. Read `scan_api()` and follow URL → GET → headers → observations → saved result.
2. Compare 401 and 403 using the local test server and explain their limitations.
3. Learn authentication versus authorization and CORS preflight with a small API
   you own before designing further checks.
4. Learn why presence checks cannot replace configuration review or enforcement tests.

No IP, domain reconnaissance, smart-contract scanning, or AI model was added.

---

## September 9, 2026 — Domain/IP and product-quality milestone

### What changed

Added Domain and IP Address as separate types while retaining Website/API behavior
and saved data. Domain queries A, AAAA, CNAME, MX, NS, TXT and CAA for an exact name.
IP provides local range metadata and an optional PTR lookup. No target services
are contacted by these modules. Evidence and explanations are displayed separately.

Improved the dashboard with type-specific input guidance, progress feedback,
assessment counts, target search and history filters. New results include UTC
recording time, elapsed time and scanner version. Markdown and JSON downloads make
results portable. A POST now redirects to the saved result: refreshing it does not
send the request again. Invalid Domain/IP input preserves the chosen type and value
so it can be corrected. Unexpected failures show a generic message rather than
leaking raw exceptions into the dashboard.

### Why these design decisions matter

- **Modularity:** each scanner produces a result dictionary; routing, storage and
  reporting remain shared. A new module should not alter the meaning of old data.
- **Bounded work:** DNS attempts and elapsed time are limited. NXDOMAIN, no-answer,
  failure, truncation and timeout are distinguished instead of called insecure.
- **Evidence versus conclusions:** record presence and IP flags are observations,
  not proof of a vulnerability. Reports must state their limits.
- **Validation:** domain labels, IDNA and IPv4/IPv6 inputs are parsed before lookup.
  The DNS utility uses an argument array and never a shell command built from input.
- **Untrusted output:** DNS/header strings are escaped on display. Markdown evidence
  uses a fence longer than any backtick sequence inside the data.
- **Persistence:** parameterized SQL, additive migrations and temporary test
  databases prevent avoidable history loss. UTC timestamps disambiguate new records.
- **Usability:** helpful examples and progress feedback reduce incorrect inputs;
  result URLs and downloads turn a one-off scan into reusable evidence.

### Study plan

1. Explain A versus AAAA, CNAME, MX, NS, TXT, CAA, PTR and TTL in your own words.
2. Compare no-answer, NXDOMAIN and SERVFAIL using the deterministic test fixtures.
3. Inspect `127.0.0.1`, `::1` and `2001:db8::1` with reverse DNS disabled. Explain
   why classification is local and why it cannot establish reachability.
4. Trace form → scanner → result → SQLite → saved page → Markdown/JSON download.
5. Learn the POST/Redirect/GET pattern and reproduce the refresh regression test.
6. Add one useful assertion to a test before expanding scanning capability.

### Quality targets

A useful product must be measured by reliable behavior, clear evidence and usable
reports—not by promises about finding vulnerabilities. Production deployment,
authenticated API workflows and AI explanations each need their own design and
verification milestone. See the product roadmap for the remaining work.

### Verification results

- All 12 regression tests passed from the installed project on macOS.
- Real `dig` queries returned records for example.com and a PTR answer for loopback.
- Live HTTP submissions saved both IP and Domain results; JSON/Markdown exports,
  type filters and the previous API result returned successfully.
- The real DNS smoke test exposed an unsupported `dig -r` option on macOS 9.10.6;
  the command was corrected and the live lookup repeated successfully.
- Final visual browser verification was blocked by the in-app browser's localhost
  navigation policy. HTTP and automated checks passed; visual verification remains
  separate from these checks.


## September 9, 2026 — Private GitHub preparation

Added source-control exclusions for databases, credentials, generated reports and
virtual environments. Added a macOS test workflow, monthly dependency-update
configuration, security notes and a short contribution/Git guide. Debug mode now
requires explicit opt-in; session secrets are supplied by the environment or
generated at startup. Updated Flask and Requests pins before regression testing.

Git records local changes; GitHub stores and reviews the remote copy. Private
repository hosting does not deploy the Flask server. Learn status, diff, staging,
commits, branches and pull requests before using force-push or history rewriting.
The first commit records the current source snapshot; earlier journal entries
remain learning notes, not reconstructed Git history.


## September 9, 2026 — Local two-account API lesson

Added a separate, reproducible lab with broken and fixed ownership checks. Each
run creates accounts A and B, two synthetic private records, and a temporary
loopback server. Four control/comparison requests per version establish whether
B can read A's exact private record. A 200 response alone is never treated as proof.

Introduced lab-specific origin/path allowlists, request and response-size budgets,
credential isolation in memory, safe exports, server cleanup and a per-process
single-run lock. Added session-bound CSRF protection to all dashboard POST forms,
trusted local hosts and cross-origin submission checks. Existing assessment
modules retain their workflows, with CSRF-aware regression tests.

The test workflow now covers portable behavior on macOS, Linux and Windows, with
DNS-specific tests remaining on macOS. The lab itself has no Unix DNS dependency.

Study authentication versus authorization first, then control experiments, precise
evidence comparison, false positives, scope enforcement and secret redaction.
Follow docs/access-control-lab.md. These lab-only controls are not yet a general
external API testing or bounty-scope system.


## September 13, 2026 — Public hardening and Render beta launch

### Completed work

Replaced development-server deployment with Gunicorn for the public service and
Waitress for direct local runs. Added a production Dockerfile, Render configuration,
health endpoint and public portfolio page. The live Render service runs the Python
runtime with Gunicorn; the Dockerfile remains a separately tested deployment option.

Public mode now requires an environment-supplied secret and enables secure cookies,
trusted-host checks, HTTPS-aware proxy handling, CSRF and Origin checks, browser
security headers, request-size limits, per-client scan limits and a four-scan global
concurrency bound. Website and API targets reject local, private, reserved and
special-use addresses, embedded credentials and nonstandard ports. Every redirect
destination is revalidated. The local vulnerable training lab returns 404 publicly.

Each public browser session receives a random owner token so visitors cannot open or
export another visitor's stored result. The service still uses temporary SQLite;
therefore this is isolation for a beta session, not durable account storage.

### Verification results

- 29 regression tests passed after adding the Render proxy-origin regression.
- The pinned dependencies returned no known vulnerabilities in `pip-audit`.
- Bandit completed without an unresolved finding.
- Gunicorn and Waitress smoke tests returned a healthy application.
- Render reported the final clean commit live; Gunicorn listened on the assigned
  port and the service returned 200 for `/`, `/healthz` and `/project`.
- The public `/lab` route returned 404 as designed.

### Challenges and resolutions

The GitHub connector could not perform a normal local `git push`, so Git blob, tree,
commit and fast-forward reference operations were used without rewriting existing
history. Render did not receive the connector-created push event automatically, so
the same committed revisions were deliberately deployed through the Render API.

Render initially selected its Python 3.14 default for the native service. A root
`.python-version` file now pins native builds to the Python 3.12 release line used
by the project and CI, removing that runtime/documentation mismatch.

A cloud verification browser sent `Origin: null` for form submissions. SentinelAI
rejected it with 403. A temporary diagnostic recorded only origin/proxy metadata and
confirmed that Render supplied the correct HTTPS scheme and host. The diagnostic was
then removed. The protection was not weakened to accept opaque origins. A regression
test verifies legitimate HTTPS origins when the proxy includes the default port.

### Lessons learned

- Public deployment changes the threat model; input validation alone is insufficient.
- An HTTP 200 health response and a live process do not replace route, header and
  failure-path tests.
- Proxy headers and browser Origin values must be normalized by meaning, not compared
  as arbitrary strings.
- A security control should not be weakened merely to satisfy a restricted test tool.
- Marketing claims must reflect the deployed architecture and current features.


## September 13, 2026 — Free public-beta preparation

Added a visible free-beta status, responsible-use guide, temporary-data notice and
safe feedback route. GitHub's beta feedback form explicitly prohibits credentials,
private targets and confidential results. The portfolio copy now distinguishes the
live native-Python Render service from the repository's optional Docker deployment.

Created a factual public-beta launch checklist, portfolio case study and social-media
draft pack. No customer accounts, permanent database, payment system, testimonials,
AI model or paid plan is claimed. Those remain potential later phases after genuine
tester feedback.


## September 17, 2026 — Arc scope, evidence and report workspace

**Local development milestone.** This entry records work in the Mac checkout. The separate candidate workspace and its guide have not been merged into the public repository. Historical test results below refer to that local version.

### Architecture and changes

Inspected the clean existing Flask/SQLite project before editing. Preserved Website,
API, Domain/IP and the two-account local lab, along with all eight existing saved
assessments. Added Arc as a separate blueprint and three additive SQLite tables;
reused existing CSRF, trusted-host and no-store response protections.

Files added: `arc_policy.py`, `arc_rpc.py`, `arc_evidence.py`, `arc_workspace.py`,
`test_arc.py`, `templates/arc_base.html`, `templates/arc.html`,
`templates/arc_fields.html`, `templates/arc_run.html`, `templates/arc_finding.html`,
`static/arc.css`, `static/arc.js`, and `docs/arc-workflow.md`.
Files updated: `app.py`, `templates/index.html`, `scanner.py`, `api_scanner.py`,
`.github/workflows/tests.yml`, `.gitignore`, `README.md`, and this journal.
The ignored `work/arc_preview.py` was a disposable browser-QA harness, not a
production module. `.venv-arc` is an ignored alternate local environment.

The policy profile encodes Jesse's supplied Circle/Arc rules and all supplied
exclusions. Exact asset approvals expire in seven days, can be revoked, and are
required before reads. Mainnet/unknown chains are refused. Arc docs were checked
for `https://rpc.testnet.arc.io`, testnet 5042002 and mainnet 5042. The current
HackerOne structured scope was not retrieved; its review remains an operator step.
The general website/API entry points and Website redirect hook reject known Arc
domains to prevent an accidental bypass of the dedicated workflow.

Metadata reads are observations, not findings. Owned transaction/receipt projections
and owned contract code fingerprints are optional; no signing, broadcasting,
arbitrary calls, exploitation or submission exists. Evidence includes UTC time,
method, sanitized request/response, source and integrity digest. Findings add
root-cause identity, confidence, optional CWE/CVSS estimates, expected/actual,
impact and numbered steps. Confirmed requires a separate manual attestation and
intact manual evidence. Edits/new duplicate evidence reset confirmation and review.
Reports remain drafts with explicit readiness gaps and manual submission only.

### Commands and verification

- Baseline: `.venv/bin/python -m unittest discover -v` — 21 tests passed once
  loopback networking was permitted.
- Installed a separate environment with the bundled Python 3.12 runtime:
  `python3 -m venv .venv-arc`, then
  `.venv-arc/bin/python -m pip install --no-cache-dir -r requirements.txt`.
- Final suite:
  `PYTHONPYCACHEPREFIX=/private/tmp/sentinelai-pycache .venv-arc/bin/python -m unittest discover -v`
  — **43 tests passed (21 existing + 22 new), 7.116 seconds** on macOS.
- Portable Arc tests were added to the existing macOS/Linux/Windows CI matrix.
  Remote CI was not run or claimed as passed.
- Final local start:
  `PYTHONPYCACHEPREFIX=/private/tmp/sentinelai-pycache SENTINELAI_PORT=5050 .venv-arc/bin/python app.py`.
  Browser reload verified the Python 3.12 app at `http://127.0.0.1:5050/arc/`.
- Browser QA verified the real dashboard link and Arc layout, then a separate
  temporary database with a loopback fixture: metadata run → saved evidence →
  explicitly synthetic Potential candidate → draft preview → Copy report success.
  No browser warnings/errors were captured during that walkthrough. HTTP export,
  manual state transitions, revision resets and duplicate merging also passed in
  tests. Existing real research tables were not seeded with synthetic candidates.

### Challenges and lessons

The sandbox initially prevented local server binding; networking permission was
needed for the existing tests and local app. Python compilation initially tried to
write Apple's cache outside the writable roots, so a temporary cache path was used.
The original Python 3.9/LibreSSL environment emitted an urllib3 warning. Rather than
replace it, created a separate Python 3.12.14/OpenSSL 3.5.8 environment and tested
and ran the final app there. The requested browser CLI was unavailable; the Codex
in-app browser performed the visual and interaction checks instead.

Redaction must precede persistence, yet generated integrity digests and explicitly
structured public transaction hashes must remain stable. Evidence is escaped in
HTML and fenced safely in Markdown. Digests establish internal consistency, not
remote authenticity. Scope approval, resource ownership, legal eligibility,
CVSS rationale, policy classification and manual confirmation remain operator
assertions, not facts an automated metadata collector can prove. Transport budgets
are measured/cooperative, and locks/cooldowns are per process; keep this a local
single-operator app. Review evidence manually for unlabeled secrets and personal data.

No live Arc RPC endpoint was contacted, no real candidate vulnerability was found,
and no HackerOne report was submitted. Jesse chose to provide and approve a live
endpoint, but the exact URL and supporting scope reference are still pending.
Next: use `docs/arc-workflow.md` to approve the exact testnet asset and perform the
four metadata reads before considering any owned-resource check or candidate.

### September 17 follow-up — screenshot-backed scope hostname

Jesse supplied screenshots of `https://hackerone.com/arc-bbp/policy_scopes`.
The first explicitly shows `rpc.testnet.arc.network` as an in-scope Domain asset;
the horizontally scrolled second view shows Bounty Eligible for the visible rows.
The first also shows a dRPC endpoint, but no provider-wide scope expansion was made.
Added only the exact primary `.network` hostname alongside the existing `.io`
host, retaining independent approvals, chain checks and all request limits.
Updated the workspace prompt and guide to use the screenshot-backed `.network`
endpoint. Added a regression test for exact matching, no mainnet/suffix/provider
expansion, and refusal without acknowledgements. No public RPC call was made.

Follow-up verification: all 44 tests passed (7.073 seconds); restarted the local app and verified the updated endpoint prompt over HTTP.

## September 18, 2026 — Program-aware bug-bounty automation

### Completed work

Added a fifth assessment type with conservative Kong and Arc HackerOne profiles.
Kong automation is limited to one unauthenticated GET against an explicit hostname
allowlist. Arc automation accepts only the two testnet RPC hosts and four fixed,
read-only JSON-RPC methods. Mainnet, arbitrary RPC methods, redirects, nonstandard
ports and out-of-scope hostnames are rejected.

Added method-level evidence, an Observation classification, a visible “not
submission-ready” state and a HackerOne draft export whose title, reproduction and
impact remain explicit manual-validation gaps. The dashboard requires users to
confirm that they re-read the current program policy before each automated run.

### Verification results

- All 35 regression tests passed, including six bug-bounty safety tests.
- Tests verify that rejected targets cause no scanner request, Arc uses only the
  fixed read-only method list, redirects stay disabled and raw automation is not
  presented as a confirmed vulnerability.
- Python compilation and diff checks passed.
- A production Gunicorn smoke test returned HTTP 200 for the health, dashboard and
  portfolio routes with scanner version 0.7.0 and the new controls visible.

### Lessons learned

- Program policy belongs in a deny-by-default allowlist, not free-form scanner input.
- A policy snapshot must record its date and still require a live-policy re-check.
- Automated reconnaissance can collect useful evidence without claiming that the
  evidence proves exploitability, impact or bounty eligibility.

## September 20, 2026 | Journal consolidation and portfolio connection

### Development record brought up to date

The GitHub journal and the older Mac checkout contained different parts of the project history. This update preserves the public beta milestones from September 13, the local Arc research workspace from September 17 and the program aware automation milestone from September 18 in one chronological record.

The GitHub repository is public. Earlier entries describing a private repository are historical notes. The local checkout inspected on September 20 remains based on the earlier access control lab milestone and contains uncommitted Arc workspace changes. It is not the same code snapshot as the current public repository.

### Two Arc implementations to keep separate

| Workstream | Recorded implementation | Status checked on September 20 |
| :--- | :--- | :--- |
| Local research workspace | Scope approvals, evidence digests, candidate records, manual verification states and report drafts | Present in the Mac checkout as uncommitted work; its `arc_*.py` modules are absent from the public repository tree |
| Public program aware scanner | Fixed read only metadata checks and conservative Kong and Arc profiles | Recorded in the public repository and its September 18 journal entry; not equivalent to the local candidate workspace |

The September 17 notes report 44 passing local tests after the hostname update. The September 18 notes report 35 tests for the public scanner branch. These counts refer to different versions and test suites. Neither suite was rerun during this documentation update. No new live assessment, vulnerability confirmation or bounty submission was performed for this journal update.

### Portfolio work

A personal portfolio was built and published at [jesse-dogara-portfolio.vercel.app](https://jesse-dogara-portfolio.vercel.app/). It presents SentinelAI as the flagship ongoing project, with emphasis on structured assessment, evidence, scope controls and reporting. The website also demonstrates responsive layout, interactive motion and clear navigation.

The portfolio is a separate HTML, CSS and JavaScript project. Publishing it does not merge the local SentinelAI workspace into the public scanner or establish new SentinelAI capabilities.

### Learning checkpoint

Personal study remains at the last documented Day 2 data types exercise. Later development entries are available to study when ready; they do not change that learning checkpoint. Resume with the existing mini challenge above when time is available, then move on to `if` statements.
