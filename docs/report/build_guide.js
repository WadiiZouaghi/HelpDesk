// Generates the personal study guide (English, with French phrases for the defense).
//   node docs/report/build_guide.js
const fs = require("fs");
const path = require("path");
const { Document, Packer, Paragraph, TextRun, AlignmentType, Footer, PageNumber } = require("docx");
const L = require("./lib");
const { h1, h2, h3, p, bullets, steps, note, code, table, pageBreak } = L;

const ROOT = path.resolve(__dirname, "..", "..");
const OUT = path.join(ROOT, "livrables", "prive", "Guide_Explications_Projet.docx");
const say = (fr) => note(`**À dire (FR)** : « ${fr} »`, "EEF6EE", "548235");

const body = [
  L.title("Understanding your DevSecOps project"),
  p("A plain-language guide to what was built, why, and how to present it. Personal study aid: not part of the graded deliverables."),
  note("Golden rule for the defense: every claim you make should point to a proof — a pipeline, a log line, a command output or a screenshot. The graders reward evidence, not adjectives."),

  h1("1. The big picture in one minute"),
  p("You took a small ticket system (HelpDesk) that was **deliberately insecure** and made it secure at every stage of its life:"),
  table(["Stage", "Question it answers", "What you have"], [
    ["Code", "Is the code itself safe?", "9 flaws found, fixed, traced to commits"],
    ["Pipeline", "Can unsafe code reach production?", "4 parallel security checks + image scan + DAST, all blocking"],
    ["Secrets", "Are passwords/keys kept out of the code?", "Injected at runtime; old ones rotated, then purged from git history"],
    ["Container", "Is the packaged app minimal and unprivileged?", "Distroless, non-root, 112 MB, 0 fixable HIGH/CRITICAL"],
    ["Orchestrator", "Is the running app locked down?", "RBAC, network isolation, admission control refusing unsafe pods"],
    ["Testing live", "Does an attacker's view confirm the fixes?", "Authenticated ZAP scan: 4 High on v0 → 0 on v1"],
    ["Operations", "Would we notice an attack, and what would we do?", "JSON logs, security metrics, alerts, incident-response plan"],
  ], [16, 38, 46]),
  say("Nous sommes partis d'une application volontairement vulnérable et nous l'avons sécurisée à chaque maillon, du code jusqu'à la détection en production. Chaque exigence est démontrée par une preuve."),

  h1("2. The application"),
  p("Flask (Python web framework) + PostgreSQL. Three roles: **user** sees only their own tickets, **agent** handles all tickets, **admin** manages accounts. Tickets contain personal data (phone, ID card number, bank details) — that is the \"sensitive data\" the brief requires."),
  p("Demo accounts (fictitious): `alice / alice123` (user), `bob / bob123` (user), `agent1 / agent123`, `admin / admin123`."),

  h1("3. The nine flaws — know these by heart"),
  table(["ID", "Flaw", "In one sentence", "Fix"], [
    ["F1", "SQL injection", "The search box text was glued into the SQL query, so `') OR 1=1--` showed everyone's tickets.", "Bound parameters: the text is data, never SQL."],
    ["F2", "XSS", "`|safe` printed user input as HTML, so a `<script>` in a comment ran in the agent's browser.", "Removed `|safe` (auto-escaping) + CSP header."],
    ["F3", "IDOR", "Changing the number in /tickets/3 showed someone else's ticket.", "Owner check → 403."],
    ["F4", "Mass assignment", "Adding `role=admin` to the sign-up form made you admin.", "Role forced to 'user' on the server."],
    ["F5", "Hard-coded secret", "The session-signing key was in the code, so anyone could forge an admin session.", "Key from the environment, rotated, purged from history."],
    ["F6", "Vulnerable libraries", "Old Flask/Werkzeug/gunicorn with known CVEs.", "Upgraded."],
    ["F7", "Bad container + config", "Ran as root, 1.6 GB, debugger exposed, no security headers.", "Distroless non-root image, gunicorn, headers."],
    ["F8", "Open redirect", "`/login?next=https://evil` sent users to a phishing site after login. Found by Semgrep, not planted.", "Only relative paths allowed."],
    ["F9", "No CSRF token", "Another site could submit forms as a logged-in user. Found by ZAP, not planted.", "Random token per session on every form."],
  ], [6, 15, 49, 30]),
  say("F1 à F7 ont été plantées volontairement ; F8 et F9 ont été découvertes par les outils eux-mêmes — c'est précisément l'intérêt d'outiller le pipeline."),

  h1("4. The pipeline — how 'blocking' works"),
  p("Every push to GitLab runs `.gitlab-ci.yml`. If a stage fails, the next stages are skipped, so vulnerable code can never be built, scanned as \"fine\", or deployed."),
  table(["Tool", "Looks at", "Fails when", "Analogy"], [
    ["Semgrep (SAST)", "Source code", "A dangerous code pattern matches", "Spell-checker for security bugs"],
    ["Trivy fs (SCA)", "requirements.txt", "A library has a fixable HIGH/CRITICAL CVE", "Checking product recalls"],
    ["Gitleaks", "Every commit in the history", "Any secret is found", "Metal detector for passwords"],
    ["Trivy config (IaC)", "Dockerfile, Kubernetes YAML", "Dangerous configuration (e.g. root)", "Building-code inspector"],
    ["Trivy image", "The built container", "Fixable HIGH/CRITICAL, embedded secret, root", "Inspecting the sealed box"],
    ["ZAP (DAST)", "The running app, logged in", "A High-risk alert", "A friendly burglar testing the doors"],
  ], [18, 22, 32, 28]),
  h3("Why HIGH+CRITICAL and not just CRITICAL?"),
  p("Because on this app the serious problems showed up as HIGH (v0 dependencies: 5 HIGH, 0 CRITICAL). Blocking only on CRITICAL would have let everything through. MEDIUM only warns, otherwise the build would always be red and people would ignore it."),
  h3("Why ignore vulnerabilities with no fix?"),
  p("A red build must point to an action. The base image has 35 HIGH with no patch published yet — nobody can fix those today. We keep the image minimal and rebuild it regularly; as soon as a fix exists, the CVE becomes 'fixed' and the build turns red automatically."),
  h3("The demo branches"),
  bullets([
    "`demo/v0-gate`: the original vulnerable code with today's pipeline → SAST, SCA and IaC fail.",
    "`demo/secret-pushed`: a fake key hard-coded on purpose → only Gitleaks fails, and the value is printed as REDACTED.",
    "`main`: everything green.",
  ]),
  say("Un secret poussé ou une vulnérabilité fait échouer le pipeline : voici les deux branches de démonstration, et main qui passe au vert."),

  h1("5. Secrets — 'revoke first, purge after'"),
  p("Once a secret is pushed, assume someone copied it. Deleting it from history does not un-copy it, so you **change it first** (rotation), then clean history."),
  steps([
    "Generated a new key and DB password; the app now refuses to start without them (no defaults).",
    "Proved the old ones are dead: an old session cookie is rejected, the old DB password fails.",
    "Rewrote git history with `git filter-repo` (6 occurrences → 0) and pushed with force (protection lifted for a minute, then restored).",
    "Asked GitLab to clean its internal references (Repository cleanup).",
    "Gitleaks on the whole history: no leaks found.",
  ]),
  p("Be ready for: \"Is the secret really gone?\" — Answer honestly: not from clones made before the purge. That is exactly why rotation comes first."),

  h1("6. Container and Kubernetes"),
  bullets([
    "**Distroless image**: no shell, no package manager — if an attacker gets code execution, there are almost no tools to use.",
    "**kind** runs a real Kubernetes cluster inside Docker. **Calico** is installed because kind's default network ignores NetworkPolicies (a classic trap: rules that silently do nothing).",
    "**RBAC**: the app's account has zero permissions and no API token. The deployer account can only update the app — not read secrets, not exec into pods.",
    "**NetworkPolicy**: deny everything, then allow only web → app, app → database, DNS, and Prometheus → metrics port.",
    "**Kyverno** (admission control) rejects any pod that runs as root, can escalate privileges, writes to its root filesystem, keeps Linux capabilities, has no resource limits or uses `:latest`. **Pod Security Admission 'restricted'** is a second, built-in layer.",
  ]),
  h3("Live commands"),
  ...code([
    "kubectl -n helpdesk get pods",
    "kubectl apply -f k8s/admission-tests/bad-deployment.yaml   # -> denied by Kyverno",
    "kubectl auth can-i get secrets -n helpdesk --as system:serviceaccount:helpdesk:ci-deployer   # -> no",
    ".\\scripts\\verify-k8s.ps1                                      # regenerates all the proofs",
  ]),
  say("Une charge non durcie est refusée par le contrôle d'admission, et l'application reste joignable après la segmentation réseau."),

  h1("7. DAST — the attacker's view"),
  p("ZAP explores the running app while logged in as alice (we inject her session cookie into every request), then actively attacks every form and parameter. In CI it runs against a throwaway environment (database + freshly built image) that exists only during the job."),
  table(["", "v0 (original)", "v1 (fixed)"], [
    ["High alerts", "4 — SQL injection, reflected XSS, stored XSS, DOM XSS", "0"],
    ["Medium alerts", "5 — no CSRF tokens, no CSP, no anti-clickjacking…", "0"],
  ], [20, 50, 30]),
  p("Why the 'baseline' jobs? The blocking gate stops vulnerable code before deployment, so DAST would never see v0. The manual baseline jobs rebuild v0 in isolation and must **find** flaws — this proves the scanner actually works."),

  h1("8. Detection and incident response"),
  bullets([
    "Every request writes one JSON log line with a **request_id** — the thread that ties an alert to the exact requests.",
    "Suspicious input (SQLi/XSS patterns), failed logins, refused accesses and CSRF failures increment a Prometheus counter.",
    "Prometheus rules raise alerts (e.g. `HelpdeskInjectionAttempt`), visible in Alertmanager and on the Grafana dashboard.",
    "The plan (`docs/INCIDENT-RESPONSE.md`) follows detect → contain → eradicate → recover → learn. Containment for a session-based attack = rotate SECRET_KEY, which logs everyone out.",
  ]),
  say("Une attaque rejouée apparaît dans la télémétrie, déclenche l'alerte, et nous déroulons le plan : détecter, contenir, éradiquer, rétablir, apprendre."),

  h1("9. Running the demo"),
  steps([
    "Start Docker Desktop. If the cluster was deleted: `.\\scripts\\deploy-kind.ps1` (≈15-20 min the first time, mostly downloads).",
    "App: http://localhost:8088 · Grafana: http://localhost:3000 (password: `kubectl -n monitoring get secret grafana-admin -o jsonpath='{.data.admin-password}'` then base64-decode) · Alertmanager: http://localhost:9093.",
    "Show the three GitLab pipelines (two red demo branches, green main).",
    "Apply the bad deployment → refused.",
    "In the app, search `') OR 1=1--` → nothing leaks; show the JSON log line and the alert.",
    "Run `.\\scripts\\verify-fixes.ps1 -Base http://localhost:8088` → 9 × OK.",
  ]),
  note("Port 8080 is used by the Oracle listener on this PC, which is why HelpDesk uses 8088 on the cluster. Your local Docker Compose stack still uses 5000.", "FFF4E5", "C55A11"),

  h1("10. Likely questions and good answers"),
  table(["Question", "Short answer"], [
    ["Does a green pipeline mean the app is secure?", "No. No tool caught the IDOR (F3); scanners only know known patterns. That's why we also have manual tests, admission control and runtime detection."],
    ["Why did your own SAST rule fail?", "Its regex ended with an invisible newline (YAML block), so it never matched. We found it by replaying our rules on v0 — security checks must be tested like code."],
    ["Why not block MEDIUM?", "The build would be red all the time and people would ignore it. MEDIUM is tracked as debt."],
    ["Why distroless?", "Fewer components = fewer CVEs and no shell for an attacker. 908 → 0 fixable HIGH/CRITICAL."],
    ["Where are the secrets in Kubernetes?", "In Secrets created at deploy time with random values, referenced by name; never in the YAML. Limitation: not encrypted in etcd on our local cluster."],
    ["What would you do with more time?", "Rate limiting on login, central log storage (Loki/SIEM), alert routing to chat/e-mail, etcd encryption or Vault, signed images."],
    ["What did the AI do?", "Generated most code/config; we must state what we verified ourselves (see report §11 — fill it in honestly)."],
  ], [35, 65]),

  h1("11. Before you submit — your to-do list"),
  bullets([
    "Fill in team name, members, and the AI-verification column in the report (§11), and write one contribution sheet per person (Annexe B).",
    "Read the report once end to end and check each number against the evidence files in `docs/evidence/`.",
    "Double-check the OWASP Top 10 **2025** category names on owasp.org.",
    "Practise the demo once from a cold start (Docker restarted).",
    "Decide whether to keep the demo branches on GitLab (they are useful live) — the secret on `demo/secret-pushed` is a random test value.",
  ]),

  h1("12. Glossary (FR ↔ EN)"),
  table(["Français", "English", "Meaning"], [
    ["Porte de sécurité bloquante", "Blocking security gate", "Pipeline stage that stops the build"],
    ["Analyse statique (SAST)", "Static analysis", "Reading the code without running it"],
    ["Analyse des dépendances (SCA)", "Software composition analysis", "Checking libraries for known CVEs"],
    ["Test dynamique (DAST)", "Dynamic testing", "Attacking the running app"],
    ["Contrôle d'admission", "Admission control", "Kubernetes gatekeeper for new workloads"],
    ["Moindre privilège", "Least privilege", "Only the rights strictly needed"],
    ["Segmentation réseau", "Network segmentation", "Only the network flows strictly needed"],
    ["Caviardage", "Redaction", "Hiding the secret value in reports"],
    ["Réponse à incident", "Incident response", "What we do once an attack is detected"],
  ], [32, 30, 38]),
];

const doc = new Document({
  styles: L.styles,
  numbering: L.numbering,
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1134, right: 1134 } } },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ size: 16, color: "808080", children: ["Page ", PageNumber.CURRENT] })] })] }) },
    children: body.flat(Infinity),
  }],
});
fs.mkdirSync(path.dirname(OUT), { recursive: true });
Packer.toBuffer(doc).then((buf) => { fs.writeFileSync(OUT, buf); console.log("written", OUT, buf.length, "bytes"); });
