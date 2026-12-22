// Generates the security report in ENGLISH (main deliverable) from the evidence.
//   node docs/report/build_report_en.js
const fs = require("fs");
const path = require("path");
const { Document, Packer, Paragraph, TextRun, AlignmentType, Footer, Header, PageNumber,
  TableOfContents } = require("docx");
const L = require("./lib");

const ROOT = path.resolve(__dirname, "..", "..");
const EV = path.join(ROOT, "docs", "evidence");
const SS = path.join(EV, "screenshots");
const OUT = path.join(ROOT, "livrables", "Security_Report_HelpDesk.docx");
const shot = (f) => path.join(SS, f);
const ev = (f) => path.join(EV, f);
const REPO = "https://gitlab.com/zouaghi.wadii69/helpdesk-devsecops";
const { h1, h2, h3, p, bullets, steps, note, code, table, image, pageBreak } = L;
let fig = 0;
const F = (t) => `Figure ${++fig} — ${t}`;

// ---------------------------------------------------------------- cover
const cover = [
  new Paragraph({ spacing: { before: 2400 } }),
  new Paragraph({ children: [new TextRun({ text: "DevSecOps · ING-5-SSIR · TEK-UP University", color: "595959", size: 22 })] }),
  L.title("Security Report — HelpDesk"),
  new Paragraph({ children: [new TextRun({ text: "Securing a deliberately vulnerable application across its whole life cycle: from source code to detection in production.", italics: true, size: 26, color: "404040" })] }),
  new Paragraph({ spacing: { before: 600 } }),
  table(["Item", "Value"], [
    ["Team", "Team SecureShift"],
    ["Members", "Wadii Zouaghi, Ahmed Zrelli"],
    ["Topic", "HelpDesk — support ticket system (user / agent / admin roles)"],
    ["Repository", REPO],
  ], [30, 70]),
  new Paragraph({ spacing: { before: 400 } }),
  note("All offensive testing described here was performed **only** against our own instances (local machine, kind cluster, ephemeral CI environments). No real data: accounts, tickets and secrets are fictitious."),
  pageBreak(),
  new Paragraph({ children: [new TextRun({ text: "Contents", bold: true, size: 32, color: L.ACCENT })] }),
  new TableOfContents("Contents", { hyperlink: true, headingStyleRange: "1-2" }),
  p("(In Word: right-click the table of contents › Update Field if page numbers are missing.)"),
  pageBreak(),
];

// ---------------------------------------------------------------- 1
const s1 = [
  h1("1. Executive summary"),
  p("We started from a deliberately vulnerable application — a Flask/PostgreSQL ticket system with three roles and personal data — and secured every link of the chain: code, continuous-integration pipeline, secrets management, container, orchestrator, dynamic testing, detection and incident response. Every requirement of the specification is backed by evidence versioned in `docs/evidence/`."),
  table(["Indicator", "v0 (vulnerable)", "v1 (secured)"], [
    ["Code flaws caught by the blocking SAST", "4", "0"],
    ["HIGH/CRITICAL dependencies (Trivy fs)", "5 HIGH", "0"],
    ["Image: size / user", "1.64 GB / root", "112 MB / 65532 (distroless)"],
    ["Image: fixable HIGH/CRITICAL", "908", "0 (35 with no published fix)"],
    ["Secrets in history (Gitleaks)", "1 (+ DB password not recognised)", "0 — rotated, then purged"],
    ["Authenticated DAST (ZAP): High / Medium", "4 / 5", "0 / 0"],
    ["F1–F9 regression checks", "—", "9 / 9 OK"],
    ["Attack → alert (incident drill)", "—", "≈ 20 seconds"],
  ], [46, 27, 27]),
  p(""),
  p("**What worked**: the security gate really blocks (red pipelines on two demonstration branches, green on `main`); DAST finds the flaws on v0 and nothing on v1; a non-hardened workload is refused at admission; a replayed attack raises an alert and triggers the response plan."),
  p("**What we own up to**: the tools revealed two flaws we had not planted (F8, F9) and a defect in our own SAST rule, found by testing our controls. The figures are orders of magnitude at a given date, not proof that no flaw remains (section 10)."),
  note("Raw tool outputs and some evidence labels are reproduced exactly as recorded; some of those labels are in French (e.g. « OK », « bloqué » = blocked, « refusé » = refused)."),
];

// ---------------------------------------------------------------- 2
const s2 = [
  h1("2. Application and scope"),
  p("**HelpDesk** manages support tickets. The topic meets the validity criterion: an application backend (Flask/gunicorn), a database (PostgreSQL 16), authentication with distinct roles (`user` creates and follows their own tickets, `agent` handles every ticket, `admin` manages accounts) and sensitive data (password hashes, e-mail, phone, ID-card and bank details quoted in tickets)."),
  table(["Component", "Choice", "Security role"], [
    ["Application", "Python 3.13, Flask 3.1, gunicorn", "Parameterised queries, CSRF, headers, JSON logs, metrics"],
    ["Database", "PostgreSQL 16", "Reachable only from the application pod"],
    ["CI", "GitLab CI (shared runners + self-hosted runner)", "4-stage blocking security gate"],
    ["Orchestrator", "Kubernetes 1.37 (kind) + Calico", "RBAC, enforced NetworkPolicy, PSA restricted"],
    ["Admission", "Kyverno 1.20 (CEL ValidatingPolicy)", "Mandatory hardening"],
    ["Observability", "Prometheus, Alertmanager, Grafana", "Detection and alerting"],
  ], [20, 38, 42]),
];

// ---------------------------------------------------------------- 3
const s3 = [
  h1("3. Threat model (STRIDE)"),
  p("The full model is in `docs/THREAT-MODEL.md`. Four trust boundaries: browser → cluster (TB1), application → database (TB2), telemetry (TB3) and the delivery chain repository → pipeline → registry → cluster (TB4)."),
  table(["STRIDE", "Main threat", "Countermeasure in place"], [
    ["Spoofing", "Forging an admin session with the leaked key (F5)", "Key injected at runtime, rotated; role re-read from the database"],
    ["Tampering", "SQL injection (F1), stored XSS (F2), CSRF (F9)", "Parameterised queries, escaping + CSP, CSRF token"],
    ["Repudiation", "Untraceable role change", "`role_changed` audit event (actor, target, request_id)"],
    ["Information disclosure", "IDOR (F3), debug traces (F7), secrets in the image", "Object-level access control, image without shell or debugger, Gitleaks"],
    ["Denial of service", "Resource exhaustion", "Mandatory CPU/memory limits (Kyverno), probes"],
    ["Elevation of privilege", "Signing up as admin (F4), container escape", "Server-side role; non-root, drop ALL, seccomp, read-only root FS"],
  ], [18, 40, 42]),
  p(""),
  p("OWASP Top 10 mapping, 2025 edition (2021 in brackets): A01 Broken Access Control (F3, F4, F8, F9) · A02 Security Misconfiguration (F7) · A03 Software Supply Chain Failures (F6) · A04 Cryptographic Failures (F5) · A05 Injection (F1, F2) · A06 Insecure Design (F4) · A09 Security Logging & Alerting Failures (section 9)."),
];

// ---------------------------------------------------------------- 4
const s4 = [
  h1("4. Initial flaws, fixes and traceability"),
  p("Each flaw was documented **before being fixed** (location, cause, impact — `docs/FLAWS.md`, tag `v0-vulnerable`), exploited in a demonstration against our own instance, then fixed in a dedicated commit."),
  table(["ID", "Flaw (v0 location)", "Detected by", "Fix", "Commit"], [
    ["F1", "SQL injection — `tickets.py` search", "Custom SAST rule, DAST (High)", "Bound parameters, LIKE escaped", "4c674ac"],
    ["F2", "Reflected + stored XSS — `|safe`", "SAST, DAST (High ×3)", "Auto-escaping, CSP", "adb930e"],
    ["F3", "IDOR — `view_ticket`, `add_comment`", "Manual test only", "Owner check → 403", "4c674ac"],
    ["F4", "Role mass assignment — `register`", "Custom SAST rule", "Role forced, re-read from DB", "73afcd7"],
    ["F5", "Hard-coded secrets — `config.py`, `.env`", "Gitleaks", "Required env vars + rotation + purge", "869d34b"],
    ["F6", "Dependencies (Flask 2.2.2…)", "Trivy fs (5 HIGH)", "Upgrades", "268fe0a"],
    ["F7", "Root container, debugger, no headers", "Trivy image/config, DAST", "Distroless non-root, headers", "9768d4c"],
    ["F8", "Open redirect `?next=` (found by tools)", "Semgrep community rules", "Relative paths only", "73afcd7"],
    ["F9", "No anti-CSRF token (found by tools)", "DAST (ZAP Medium)", "Per-session token", "adb930e"],
  ], [6, 31, 22, 27, 14]),
  p(""),
  p("`scripts/verify-fixes.ps1` replays every weakness against the application and expects it to be blocked:"),
  ...code(L.readEvidence(ev("02-verification-correctifs.txt"), (l) => l.trim().length > 0)),
  ...image(shot("15-app-xss-echappe.jpg"), F("v1 on the cluster: the <script> payload is displayed as plain text (F2 fixed)."), 460),
  ...image(shot("16-app-idor-refuse.jpg"), F("alice requests bob's ticket #3: « Accès refusé » = access denied (F3 fixed, access_denied event logged)."), 380),
];

// ---------------------------------------------------------------- 5
const s5 = [
  h1("5. Pipeline and blocking security stage"),
  p("The GitLab pipeline (`.gitlab-ci.yml`) has four stages. The four static checks run **in parallel**: each one runs and blocks independently, so a single run shows everything that is wrong; the build only happens if all four are green."),
  table(["Stage", "Control", "Tool", "Breaks the build when…"], [
    ["static_security", "Static analysis", "Semgrep (custom rules + community packs as advisory)", "a custom rule matches"],
    ["static_security", "Dependencies", "Trivy fs", "fixable HIGH/CRITICAL"],
    ["static_security", "Secrets (+ redaction)", "Gitleaks, full history of the commit", "any secret, no exception"],
    ["static_security", "Infrastructure as code", "Trivy config (Dockerfile, k8s manifests)", "HIGH/CRITICAL misconfiguration"],
    ["build", "Build + publish", "Docker (project registry)", "—"],
    ["image_security", "Container image", "Trivy image", "fixable HIGH/CRITICAL, secret, root"],
    ["dynamic_test", "Authenticated DAST", "OWASP ZAP on an ephemeral environment", "a High alert"],
  ], [21, 18, 34, 27]),
  h2("5.1 Blocking policy"),
  bullets([
    "**HIGH and CRITICAL block**, MEDIUM warns. On this application the serious flaws show up as HIGH (v0 dependencies: 5 HIGH / 0 CRITICAL): blocking only on CRITICAL would have let almost everything through.",
    "**Vulnerabilities with no published fix do not block** (`--ignore-unfixed`): a red build must point to an action someone can take. Mitigated by a minimal distroless base and regular rebuilds.",
    "**Secrets: zero tolerance**, never allow-listed — a secret is revoked and purged.",
    "**Exceptions must be dated**: `.trivyignore` with a justification, at most 7 days for a CRITICAL and 30 for a HIGH; `# nosemgrep` justified in a comment (one single occurrence, a validated redirect).",
  ]),
  h2("5.2 Evidence: the pipeline blocks"),
  p("Two demonstration branches exercise the gate with the current pipeline, and `main` goes green:"),
  ...image(shot("10-pipeline-demo-v0-gate.jpg"), F("Branch demo/v0-gate: the original v0 code fails SAST, SCA and IaC; later stages are skipped.")),
  ...image(shot("13-semgrep-v0-bloque.jpg"), F("SAST job on v0: 4 findings from the custom rules, exit code 1.")),
  ...image(shot("11-pipeline-demo-secret-pushed.jpg"), F("Branch demo/secret-pushed: only Gitleaks fails (test secret hard-coded on purpose).")),
  ...image(shot("12-gitleaks-secret-bloque.jpg"), F("Gitleaks: value redacted (REDACTED), rule helpdesk-hardcoded-secret-key.")),
  ...image(shot("14-pipeline-main-vert.jpg"), F("main (v1): every stage green, DAST included.")),
];

// ---------------------------------------------------------------- 6
const s6 = [
  h1("6. Secrets management: revoke first, purge after"),
  p("A pushed secret must be treated as compromised: it may already have been cloned or copied into a log. Rotation therefore always comes before cleaning the history (full procedure: `docs/SECRETS-INCIDENT.md`)."),
  ...steps([
    "**Detection** — Gitleaks finds the `SECRET_KEY` in `app/config.py` (initial commit).",
    "**Revocation** — new random key and PostgreSQL password, injected at runtime (untracked `.env` locally, Kubernetes Secret on deployment).",
    "**Verification** — a real session cookie issued by v0 is rejected by v1; PostgreSQL rejects the old password.",
    "**Removal from code** — `fix(F5)` commit: required variables, `.env` removed from the index.",
    "**Purge** — `git filter-repo` replaces both values and removes `.env` from every commit (6 occurrences → 0), after a backup bundle.",
    "**Publication** — force-push temporarily allowed on `main`, then protection restored; GitLab *Repository cleanup* with the commit map to drop internal references.",
    "**Check** — Gitleaks on the whole history: *no leaks found*.",
  ]),
  ...code(L.readEvidence(ev("01-rotation-secrets.txt"), (l) => l.trim().length > 0)),
  ...code(L.readEvidence(ev("05-gitleaks-apres-purge.txt"), (l) => l.trim().length > 0)),
];

// ---------------------------------------------------------------- 7
const k8sLines = L.readEvidence(ev("08-kubernetes.txt"));
const k8sSection = (start, end) => {
  const i = k8sLines.findIndex((l) => l.startsWith(start));
  const j = end ? k8sLines.findIndex((l, k) => k > i && l.startsWith(end)) : k8sLines.length;
  return i < 0 ? ["(section not found)"] : k8sLines.slice(i, j < 0 ? k8sLines.length : j).filter((l) => l.trim());
};
const s7 = [
  h1("7. Hardened container and deployment"),
  h2("7.1 Image"),
  table(["", "v0", "v1"], [
    ["Base", "full python:3.10, single stage", "distroless python3-debian13, multi-stage"],
    ["User", "root", "65532 (nonroot)"],
    ["Content", "`.env`, `.git`, build tools", "code + dependencies only (`.dockerignore`)"],
    ["Server", "Flask dev server + debugger", "gunicorn, control socket disabled"],
    ["Size / fixable HIGH-CRITICAL", "1.64 GB / 908", "112 MB / 0"],
  ], [26, 37, 37]),
  h2("7.2 Kubernetes"),
  p("Local deployment on **kind** (accepted by the specification). kind's default CNI does not enforce NetworkPolicy, so it is disabled in favour of **Calico**. The whole cluster is rebuilt by `scripts/deploy-kind.ps1`; the evidence is regenerated by `scripts/verify-k8s.ps1`."),
  bullets([
    "**Least privilege**: service accounts with no rights at all and no API token mounted; `ci-deployer` can only update the Deployment in its own namespace (no Secrets, no exec).",
    "**Security context**: non-root, `allowPrivilegeEscalation: false`, capabilities `drop: ALL`, seccomp `RuntimeDefault`, read-only root filesystem, CPU/memory limits.",
    "**Secrets**: created at deployment with random values and referenced through `secretKeyRef` — never in clear text in the manifests.",
    "**Segmentation**: `default-deny-all` (ingress and egress), then targeted flows: HTTP 5000 to the app, app → database 5432, DNS, metrics 9100 from `monitoring` only.",
    "**Admission**: Kyverno `ValidatingPolicy` in Deny mode (6 CEL rules, also generated for Deployments, StatefulSets, Jobs…) **and** Pod Security Admission `restricted` as defence in depth.",
  ]),
  h3("Hardened workloads running"),
  ...code(k8sSection("### 1.", "### 2.")),
  h3("Non-compliant workloads refused"),
  ...code(k8sSection("### 2.", "### 3.")),
  h3("RBAC and network segmentation"),
  ...code(k8sSection("### 3.", "### 5.")),
];

// ---------------------------------------------------------------- 8
const dastV0 = L.readEvidence(ev("06-dast-v0.txt"), (l) => /^(High|Medium|\[dast\] OK)/.test(l));
const dastV1 = L.readEvidence(ev("07-dast-v1.txt"), (l) => /^(High|Medium|Low|\[dast\] OK|FAIL-NEW)/.test(l));
const s8 = [
  h1("8. Dynamic security testing"),
  p("The `dast:zap` job starts a **dedicated ephemeral environment** — PostgreSQL and the image that has just been scanned, as CI services on an isolated network — then runs a full OWASP ZAP scan (spider + active attack). The scan is **authenticated**: the script logs in with a test account and injects the session cookie into every ZAP request."),
  p("To prove the scanner really detects flaws even though the static gate keeps vulnerable code away from deployment, the manual `build:v0-baseline` / `dast:v0-baseline` jobs rebuild the original application from the `v0-vulnerable` tag and **fail if ZAP finds nothing**."),
  table(["ZAP alert", "Risk", "Flaw", "v0", "v1"], [
    ["SQL Injection (param `q`)", "High", "F1", "found", "—"],
    ["Cross Site Scripting (Reflected, `q`)", "High", "F2", "found", "—"],
    ["Cross Site Scripting (Persistent, `body`)", "High", "F2", "found", "—"],
    ["Cross Site Scripting (DOM Based)", "High", "F2", "found", "—"],
    ["Absence of Anti-CSRF Tokens", "Medium", "F9", "found", "—"],
    ["CSP Header Not Set / Missing Anti-clickjacking", "Medium", "F7", "found", "—"],
  ], [44, 11, 9, 18, 18]),
  p(""),
  p("Four distinct flaws are confirmed dynamically (F1, F2, F7, F9 — the specification asks for two) and then disappear: on v1, **0 High and 0 Medium**, only two Low alerts. The CI baseline job and the local run give exactly the same v0 result (4 High / 5 Medium)."),
  h3("v0 summary (excerpt)"),
  ...code(dastV0),
  h3("v1 summary (excerpt)"),
  ...code(dastV1),
  ...image(shot("20-zap-rapport-v0.jpg"), F("ZAP HTML report on v0 (alert summary).")),
  ...image(shot("21-ci-dast-v1.jpg"), F("dast:zap job in CI on v1: no High alert, the deployment goes through.")),
  ...image(shot("22-ci-dast-v0-baseline.jpg"), F("dast:v0-baseline job in CI: the v0 flaws are found again.")),
];

// ---------------------------------------------------------------- 9
const s9 = [
  h1("9. Observability, detection and incident response"),
  bullets([
    "**Structured logs**: one JSON line per event, with a `request_id` (returned in the `X-Request-ID` header), `user_id`, path and status — never a password, cookie, e-mail or request content (only the *name* of the suspicious parameter).",
    "**Security metrics**: `helpdesk_security_events_total{event}` (injection attempts, failed logins, refused accesses, CSRF rejections, role changes), requests and latency, exposed on an internal port (9100) reachable only from the `monitoring` namespace.",
    "**Alerts** (`monitoring/helpdesk-monitoring.yaml`): `HelpdeskInjectionAttempt` (critical), `HelpdeskBruteForce`, `HelpdeskAccessDeniedSpike`, `HelpdeskCSRFFailures`, each pointing to the matching scenario of the response plan.",
  ]),
  ...code(L.readEvidence(ev("03-journaux-structures.txt")).slice(0, 4).map((l) => (l.length > 160 ? l.slice(0, 157) + "…" : l))),
  h2("9.1 Drill: replayed attack and response plan"),
  p("`scripts/incident-drill.ps1` replays an attack from a test account against the cluster, then runs scenario A of the plan. Recorded timeline (labels: ATTAQUE = attack, DÉTECTER = detect, QUALIFIER = triage, CONTENIR = contain, ÉRADIQUER = eradicate, RÉTABLIR = recover, APPRENDRE = learn):"),
  ...code(L.readEvidence(ev("09-exercice-incident.txt"), (l) => l.trim().length > 0), 70),
  p("The attack started at 13:31:01; the critical alert fired at 13:31:21 — about **20 seconds** later. Containment rotated the session-signing key (every session invalidated: the attacker's old cookie now gets a redirect to `/login`), the 9 regression checks passed and the service was nominal by 13:32:07."),
  ...image(shot("30-grafana-securite.jpg"), F("Grafana « HelpDesk — Sécurité » dashboard during the attack (injection attempts, refused accesses, CSRF rejections).")),
  ...image(shot("31-alertmanager-alerte.jpg"), F("Alertmanager: HelpdeskInjectionAttempt fired, with the runbook link to the response plan.")),
  p("The full plan (roles, P1–P3 severities, three scenarios, incident log template) is in `docs/INCIDENT-RESPONSE.md`."),
];

// ---------------------------------------------------------------- 10
const s10 = [
  h1("10. Critical reflection: what our controls do NOT prove"),
  bullets([
    "**A green pipeline is not proof of security.** No tool caught the IDOR (F3): neither SAST (patterns) nor DAST (it cannot know that alice must not see bob's ticket). Business logic needs dedicated tests and human review.",
    "**Our own rules can be wrong.** The custom SAST rule for F1 never fired for part of the project (an invisible trailing newline in its regular expression); the v0 pipeline failed anyway thanks to the other rules, which hid the defect. Found by replaying the rules on v0. Lesson: a security control must be tested like code.",
    "**Scanners only see what is known.** Published CVEs, recognisable secret formats: Gitleaks did not detect the v0 PostgreSQL password. 35 vulnerabilities in the base image have no fix yet and are tolerated by policy.",
    "**False positives and nuance.** On v0, ZAP reports a « Buffer Overflow » on a ticket title: it is actually an unhandled 500 error (title too long for the column), not a memory overflow. The severity shown by a tool must be assessed by a human. Likewise the alert counts « 2.286 attempts »: Prometheus extrapolates `increase()` over its window.",
    "**The figures are orders of magnitude** at a given date: an image's CVE count changes every week, pipeline durations depend on shared runners. A detection that relies on metrics also has a blind spot: during the first drill Prometheus had just started and the alert did not fire — the very first attack after a fresh install can be missed.",
    "**Accepted limits**: no rate limiting (brute force is detected, not prevented), alerts not routed to a channel, logs not centralised (no Loki/SIEM), Kubernetes Secrets not encrypted in etcd on the local cluster, `Secure` cookie flag disabled for the local HTTP demo, history purge with no effect on clones made before it.",
    "**Tooling surprises met**: the official Semgrep image fails silently on GitLab shared runners (worked around with pip, `setuptools<81`); Kyverno 1.20 removed the legacy `ClusterPolicy` format (policies migrated to CEL); Gitleaks read every branch of the CI clone (scoped to the commit under test); host port 8080 was already taken by a local Oracle listener (app moved to 8088).",
  ]),
];

// ---------------------------------------------------------------- 11
const s11 = [
  h1("11. Declaration of AI assistance"),
  p("In line with §6 of the project specification, we declare that an AI assistant (Claude, by Anthropic) was used during this project to help write application code, pipeline and infrastructure configuration, scripts, documentation and this report. Its contributions are also visible in the repository's commit history."),
  p("Every result presented here was validated by execution rather than taken on trust: the pipelines, scans, admission tests, network tests and incident drill were run, and their outputs are preserved in `docs/evidence/`. The team is responsible for the content of this report."),
];

// ---------------------------------------------------------------- appendix
const s12 = [
  h1("Appendix — Live demonstration (defense)"),
  steps([
    "Pipeline that blocks: open the pipelines of branches `demo/v0-gate` and `demo/secret-pushed` (red), then `main` (green). Live option: push a branch with a hard-coded key and watch it fail.",
    "Hardened application: `kubectl -n helpdesk get pods`, then `kubectl apply -f k8s/admission-tests/bad-deployment.yaml` → refused by Kyverno.",
    "One detection: run `scripts/incident-drill.ps1` (or search `') OR 1=1--` in the app at http://localhost:8088), show the JSON log line with its request_id, then the alert in Alertmanager (http://localhost:9093) and the Grafana dashboard (http://localhost:3000).",
    "Regression: `scripts/verify-fixes.ps1 -Base http://localhost:8088` → 9 × OK.",
  ]),
];

const doc = new Document({
  creator: "HelpDesk team",
  title: "Security Report — HelpDesk",
  styles: L.styles,
  numbering: L.numbering,
  features: { updateFields: true },
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1134, right: 1134 } } },
    headers: { default: new Header({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, children: [new TextRun({ text: "HelpDesk — DevSecOps security report", size: 16, color: "808080" })] })] }) },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ size: 16, color: "808080", children: ["Page ", PageNumber.CURRENT, " / ", PageNumber.TOTAL_PAGES] })] })] }) },
    children: [cover, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12].flat(Infinity),
  }],
});
fs.mkdirSync(path.dirname(OUT), { recursive: true });
Packer.toBuffer(doc).then((buf) => { fs.writeFileSync(OUT, buf); console.log("written", OUT, buf.length, "bytes"); });
