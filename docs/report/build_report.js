// Generates the security report (Word) from the repository's evidence.
// Run (from the project root, in the docgen container):
//   node docs/report/build_report.js
const fs = require("fs");
const path = require("path");
const { Document, Packer, Paragraph, TextRun, AlignmentType, Footer, Header, PageNumber,
  TableOfContents } = require("docx");
const L = require("./lib");

const ROOT = path.resolve(__dirname, "..", "..");
const EV = path.join(ROOT, "docs", "evidence");
const SS = path.join(EV, "screenshots");
const OUT = path.join(ROOT, "livrables", "Rapport_Securite_HelpDesk.docx");
const shot = (f) => path.join(SS, f);
const ev = (f) => path.join(EV, f);
const REPO = "https://gitlab.com/zouaghi.wadii69/helpdesk-devsecops";

const { h1, h2, h3, p, bullets, steps, note, code, table, image, pageBreak } = L;
let fig = 0;
const F = (t) => `Figure ${++fig} — ${t}`;

// ---------------------------------------------------------------- page de garde
const cover = [
  new Paragraph({ spacing: { before: 2400 } }),
  new Paragraph({ alignment: AlignmentType.LEFT, children: [new TextRun({ text: "DevSecOps · ING-5-SSIR · TEK-UP University", color: "595959", size: 22 })] }),
  L.title("Rapport de sécurité — HelpDesk"),
  new Paragraph({ children: [new TextRun({ text: "Sécuriser une application vulnérable sur tout son cycle de vie : du code source à la détection en production.", italics: true, size: 26, color: "404040" })] }),
  new Paragraph({ spacing: { before: 600 } }),
  L.table(["Élément", "Valeur"], [
    ["Équipe", "Team SecureShift"],
    ["Membres", "Wadii Zouaghi, Ahmed Zrelli"],
    ["Thème", "HelpDesk — système de tickets de support (rôles user / agent / admin)"],
    ["Dépôt", REPO],
  ], [30, 70]),
  new Paragraph({ spacing: { before: 400 } }),
  L.note("Tous les tests offensifs décrits ici ont été menés **uniquement** sur nos propres instances (poste local, cluster kind, environnements éphémères de CI). Aucune donnée réelle : comptes, tickets et secrets sont fictifs."),
  pageBreak(),
  new Paragraph({ heading: undefined, children: [new TextRun({ text: "Sommaire", bold: true, size: 32, color: L.ACCENT })] }),
  new TableOfContents("Sommaire", { hyperlink: true, headingStyleRange: "1-2" }),
  p("(Dans Word : clic droit sur le sommaire › Mettre à jour les champs, si les numéros de page n'apparaissent pas.)", { }),
  pageBreak(),
];

// ---------------------------------------------------------------- 1. synthèse
const s1 = [
  h1("1. Synthèse"),
  p("Nous sommes partis d'une application volontairement vulnérable — un système de tickets Flask/PostgreSQL avec trois rôles et des données personnelles — et l'avons sécurisée à chaque maillon : code, pipeline d'intégration continue, gestion des secrets, conteneur, orchestrateur, tests dynamiques, détection et réponse à incident. Chaque exigence du cahier des charges est démontrée par une preuve versionnée dans `docs/evidence/`."),
  table(["Indicateur", "v0 (vulnérable)", "v1 (sécurisée)"], [
    ["Failles de code détectées par le SAST bloquant", "4", "0"],
    ["Dépendances HIGH/CRITICAL (Trivy fs)", "5 HIGH", "0"],
    ["Image : taille / utilisateur", "1,64 Go / root", "112 Mo / 65532 (distroless)"],
    ["Image : HIGH/CRITICAL corrigeables", "908", "0 (35 sans correctif publié)"],
    ["Secrets dans l'historique (Gitleaks)", "1 (+ mot de passe DB non reconnu)", "0 — rotation puis purge"],
    ["DAST authentifié (ZAP) : High / Medium", "4 / 5", "0 / 0"],
    ["Contrôles de non-régression F1-F9", "—", "9 / 9 OK"],
  ], [46, 27, 27]),
  p(""),
  p("**Ce qui a fonctionné** : la porte de sécurité bloque réellement (pipelines rouges sur deux branches de démonstration, vert sur `main`), le DAST retrouve les failles sur v0 puis plus rien sur v1, une charge non durcie est refusée à l'admission, et une attaque rejouée déclenche une alerte et le plan de réponse."),
  p("**Ce que nous assumons** : les outils ont révélé deux failles que nous n'avions pas plantées (F8, F9) et une erreur dans notre propre règle SAST, découverte en testant nos contrôles. Ces chiffres sont des ordres de grandeur valables à une date donnée, pas une preuve d'absence de faille (section 10)."),
];

// ---------------------------------------------------------------- 2. application
const s2 = [
  h1("2. Application et périmètre"),
  p("**HelpDesk** gère des tickets de support. Le thème satisfait le critère de validité : un service backend (Flask/gunicorn), une base de données (PostgreSQL 16), une authentification à rôles distincts (`user` crée et suit ses tickets, `agent` traite tous les tickets, `admin` gère les comptes) et des données sensibles (hachés de mots de passe, e-mail, téléphone, numéros de CIN et RIB cités dans les tickets)."),
  table(["Composant", "Choix", "Rôle sécurité"], [
    ["Application", "Python 3.13, Flask 3.1, gunicorn", "Requêtes paramétrées, CSRF, en-têtes, journaux JSON, métriques"],
    ["Base", "PostgreSQL 16", "Accessible uniquement depuis le pod applicatif"],
    ["CI", "GitLab CI (runners partagés + runner auto-hébergé)", "Porte de sécurité bloquante en 4 étapes"],
    ["Orchestrateur", "Kubernetes 1.37 (kind) + Calico", "RBAC, NetworkPolicy appliquées, PSA restricted"],
    ["Admission", "Kyverno 1.20 (ValidatingPolicy CEL)", "Durcissement obligatoire"],
    ["Observabilité", "Prometheus, Alertmanager, Grafana", "Détection et alertes"],
  ], [20, 38, 42]),
];

// ---------------------------------------------------------------- 3. modèle de menace
const s3 = [
  h1("3. Modèle de menace (STRIDE)"),
  p("Le modèle complet est dans `docs/THREAT-MODEL.md`. Quatre frontières de confiance : navigateur → cluster (TB1), application → base (TB2), télémétrie (TB3) et chaîne de livraison dépôt → pipeline → registre → cluster (TB4)."),
  table(["STRIDE", "Menace principale", "Contre-mesure en place"], [
    ["Spoofing", "Forger une session admin avec la clé divulguée (F5)", "Clé injectée à l'exécution, rotation, rôle relu en base"],
    ["Tampering", "Injection SQL (F1), XSS stocké (F2), CSRF (F9)", "Requêtes paramétrées, échappement + CSP, jeton CSRF"],
    ["Repudiation", "Changement de rôle non traçable", "Événement d'audit `role_changed` (acteur, cible, request_id)"],
    ["Information disclosure", "IDOR (F3), traces de debug (F7), secrets dans l'image", "Contrôle d'accès objet, image sans shell ni debugger, Gitleaks"],
    ["Denial of service", "Épuisement de ressources", "Limites CPU/mémoire obligatoires (Kyverno), sondes"],
    ["Elevation of privilege", "Inscription en admin (F4), évasion de conteneur", "Rôle forcé serveur ; non-root, drop ALL, seccomp, RO rootfs"],
  ], [18, 40, 42]),
  p(""),
  p("Cartographie OWASP Top 10, édition 2025 (2021 entre parenthèses) : A01 Broken Access Control (F3, F4, F8, F9) · A02 Security Misconfiguration (F7) · A03 Software Supply Chain Failures (F6) · A04 Cryptographic Failures (F5) · A05 Injection (F1, F2) · A06 Insecure Design (F4) · A09 Logging & Alerting Failures (traité en section 9)."),
];

// ---------------------------------------------------------------- 4. failles
const s4 = [
  h1("4. Failles initiales, correctifs et traçabilité"),
  p("Chaque faille a été documentée **avant correction** (emplacement, cause, impact — `docs/FLAWS.md`, tag `v0-vulnerable`), exploitée en démonstration sur notre instance, puis corrigée dans un commit dédié."),
  table(["ID", "Faille (emplacement v0)", "Détectée par", "Correctif", "Commit"], [
    ["F1", "Injection SQL — `tickets.py` recherche", "SAST maison, DAST (High)", "Paramètres liés, LIKE échappé", "4c674ac"],
    ["F2", "XSS réfléchi + stocké — `|safe`", "SAST, DAST (High ×3)", "Auto-échappement, CSP", "adb930e"],
    ["F3", "IDOR — `view_ticket`, `add_comment`", "Test manuel uniquement", "Contrôle propriétaire → 403", "4c674ac"],
    ["F4", "Mass assignment du rôle — `register`", "SAST maison", "Rôle forcé, relu en base", "73afcd7"],
    ["F5", "Secrets en dur — `config.py`, `.env`", "Gitleaks", "Env. obligatoire + rotation + purge", "869d34b"],
    ["F6", "Dépendances (Flask 2.2.2…)", "Trivy fs (5 HIGH)", "Mises à jour", "268fe0a"],
    ["F7", "Conteneur root, debug, sans en-têtes", "Trivy image/config, DAST", "Distroless non-root, en-têtes", "9768d4c"],
    ["F8", "Redirection ouverte `?next=` (découverte)", "Semgrep communautaire", "Chemins relatifs seulement", "73afcd7"],
    ["F9", "Absence de jeton CSRF (découverte)", "DAST (ZAP Medium)", "Jeton par session", "adb930e"],
  ], [6, 31, 22, 27, 14]),
  p(""),
  p("Le script `scripts/verify-fixes.ps1` rejoue chaque faiblesse contre l'application et attend qu'elle soit bloquée :"),
  ...L.code(L.readEvidence(ev("02-verification-correctifs.txt"), (l) => l.trim().length > 0)),
  ...image(shot("15-app-xss-echappe.jpg"), F("Application v1 sur le cluster : la charge <script> est affichée comme du texte (F2 corrigée)."), 520),
  ...image(shot("16-app-idor-refuse.jpg"), F("alice demande le ticket #3 de bob : « Accès refusé » (F3 corrigée, événement access_denied journalisé)."), 420),
];

// ---------------------------------------------------------------- 5. pipeline
const s5 = [
  h1("5. Pipeline et étape de sécurité bloquante"),
  p("Le pipeline GitLab (`.gitlab-ci.yml`) enchaîne quatre étapes. Les quatre contrôles statiques tournent **en parallèle** : chacun s'exécute et bloque indépendamment, ce qui montre d'un coup tout ce qui ne va pas ; la construction n'a lieu que si tous sont verts."),
  table(["Étape", "Contrôle", "Outil", "Casse le build si…"], [
    ["static_security", "Analyse statique", "Semgrep (règles maison + packs communautaires en indicatif)", "une règle maison se déclenche"],
    ["static_security", "Dépendances", "Trivy fs", "HIGH/CRITICAL corrigeable"],
    ["static_security", "Secrets (+ caviardage)", "Gitleaks, historique complet du commit", "tout secret, sans exception"],
    ["static_security", "Infrastructure en code", "Trivy config (Dockerfile, manifestes k8s)", "mauvaise config HIGH/CRITICAL"],
    ["build", "Construction + publication", "Docker (registre du projet)", "—"],
    ["image_security", "Image de conteneur", "Trivy image", "HIGH/CRITICAL corrigeable, secret, root"],
    ["dynamic_test", "DAST authentifié", "OWASP ZAP sur environnement éphémère", "alerte High"],
  ], [21, 18, 34, 27]),
  h2("5.1 Politique de blocage"),
  bullets([
    "**HIGH et CRITICAL bloquent**, MEDIUM avertit. Sur cette application les failles graves ressortent en HIGH (5 HIGH / 0 CRITICAL sur les dépendances v0) : bloquer seulement sur CRITICAL aurait laissé passer l'essentiel.",
    "**Vulnérabilités sans correctif publié non bloquantes** (`--ignore-unfixed`) : un build rouge doit pointer vers une action possible. Compensé par une base distroless minimale et des reconstructions régulières.",
    "**Secrets : tolérance zéro**, jamais de liste blanche — un secret se révoque et se purge.",
    "**Exceptions datées** : `.trivyignore` avec justification, 7 jours maximum pour un CRITICAL, 30 pour un HIGH ; `# nosemgrep` justifié en commentaire (une seule occurrence, redirection validée).",
  ]),
  h2("5.2 Preuves : le pipeline bloque"),
  p("Deux branches de démonstration exercent la porte avec le pipeline actuel, et `main` passe au vert :"),
  ...image(shot("10-pipeline-demo-v0-gate.jpg"), F("Branche demo/v0-gate : le code v0 d'origine fait échouer SAST, SCA et IaC ; la suite est sautée.")),
  ...image(shot("13-semgrep-v0-bloque.jpg"), F("Job SAST sur v0 : 4 findings des règles maison, exit code 1.")),
  ...image(shot("11-pipeline-demo-secret-pushed.jpg"), F("Branche demo/secret-pushed : seul Gitleaks échoue (secret de test codé en dur).")),
  ...image(shot("12-gitleaks-secret-bloque.jpg"), F("Gitleaks : valeur caviardée (REDACTED), règle helpdesk-hardcoded-secret-key.")),
  ...image(shot("14-pipeline-main-vert.jpg"), F("main (v1) : toutes les étapes au vert, DAST compris.")),
];

// ---------------------------------------------------------------- 6. secrets
const s6 = [
  h1("6. Gestion des secrets : révoquer d'abord, purger ensuite"),
  p("Un secret poussé doit être considéré comme compromis : il a pu être cloné ou copié dans un journal. La rotation précède donc toujours le nettoyage de l'historique (procédure détaillée : `docs/SECRETS-INCIDENT.md`)."),
  ...steps([
    "**Détection** — Gitleaks trouve la `SECRET_KEY` dans `app/config.py` (commit initial).",
    "**Révocation** — nouvelle clé et nouveau mot de passe PostgreSQL aléatoires, injectés à l'exécution (`.env` non versionné en local, Secret Kubernetes au déploiement).",
    "**Vérification** — un vrai cookie de session émis par v0 est refusé par v1 ; l'ancien mot de passe est rejeté par PostgreSQL.",
    "**Retrait du code** — commit `fix(F5)` : variables obligatoires, `.env` retiré de l'index.",
    "**Purge** — `git filter-repo` remplace les deux valeurs et retire `.env` de tous les commits (6 occurrences → 0), après sauvegarde en bundle.",
    "**Publication** — force-push autorisé temporairement sur `main`, puis protection rétablie ; *Repository cleanup* GitLab avec la commit-map pour supprimer les références internes.",
    "**Contrôle** — Gitleaks sur tout l'historique : *no leaks found*.",
  ]),
  ...L.code(L.readEvidence(ev("01-rotation-secrets.txt"), (l) => l.trim().length > 0)),
  ...L.code(L.readEvidence(ev("05-gitleaks-apres-purge.txt"), (l) => l.trim().length > 0)),
];

// ---------------------------------------------------------------- 7. conteneur + k8s
const k8sLines = L.readEvidence(ev("08-kubernetes.txt"));
const k8sSection = (start, end) => {
  const i = k8sLines.findIndex((l) => l.startsWith(start));
  const j = end ? k8sLines.findIndex((l, k) => k > i && l.startsWith(end)) : k8sLines.length;
  return i < 0 ? ["(section introuvable)"] : k8sLines.slice(i, j < 0 ? k8sLines.length : j).filter((l) => l.trim());
};
const s7 = [
  h1("7. Conteneur et déploiement durci"),
  h2("7.1 Image"),
  table(["", "v0", "v1"], [
    ["Base", "python:3.10 complète, mono-étage", "distroless python3-debian13, multi-étapes"],
    ["Utilisateur", "root", "65532 (nonroot)"],
    ["Contenu", "`.env`, `.git`, outils de build", "code + dépendances seulement (`.dockerignore`)"],
    ["Serveur", "Flask dev + debugger", "gunicorn, socket de contrôle désactivé"],
    ["Taille / HIGH-CRITICAL corrigeables", "1,64 Go / 908", "112 Mo / 0"],
  ], [26, 37, 37]),
  h2("7.2 Kubernetes"),
  p("Déploiement local sur **kind** (accepté par le cahier des charges). Le CNI par défaut de kind n'applique pas les NetworkPolicy : il est désactivé au profit de **Calico**. Tout le cluster se reconstruit avec `scripts/deploy-kind.ps1` ; les preuves se régénèrent avec `scripts/verify-k8s.ps1`."),
  bullets([
    "**Moindre privilège** : comptes de service sans aucun droit ni jeton d'API monté ; `ci-deployer` ne peut que mettre à jour le Deployment de son namespace (ni Secrets, ni exec).",
    "**Contexte de sécurité** : non-root, `allowPrivilegeEscalation: false`, capabilities `drop: ALL`, seccomp `RuntimeDefault`, système de fichiers racine en lecture seule, limites CPU/mémoire.",
    "**Secrets** : créés au déploiement avec des valeurs aléatoires, référencés par `secretKeyRef` — jamais en clair dans les manifestes.",
    "**Segmentation** : `default-deny-all` (entrée et sortie), puis flux ciblés : HTTP 5000 vers l'application, application → base 5432, DNS, métriques 9100 depuis `monitoring` uniquement.",
    "**Admission** : Kyverno `ValidatingPolicy` en mode Deny (6 règles CEL, générées aussi pour Deployments, StatefulSets, Jobs…) **et** Pod Security Admission `restricted` en défense en profondeur.",
  ]),
  h3("Charges durcies en service"),
  ...L.code(k8sSection("### 1.", "### 2.")),
  h3("Charges non conformes refusées"),
  ...L.code(k8sSection("### 2.", "### 3.")),
  h3("RBAC et segmentation réseau"),
  ...L.code(k8sSection("### 3.", "### 5.")),
];

// ---------------------------------------------------------------- 8. DAST
const dastV0 = L.readEvidence(ev("06-dast-v0.txt"), (l) => /^(High|Medium|\[dast\] OK)/.test(l));
const dastV1 = L.readEvidence(ev("07-dast-v1.txt"), (l) => /^(High|Medium|Low|\[dast\] OK|FAIL-NEW)/.test(l));
const s8 = [
  h1("8. Tests de sécurité dynamiques"),
  p("Le job `dast:zap` démarre un **environnement éphémère dédié** — PostgreSQL et l'image qui vient d'être scannée, en services CI sur un réseau isolé — puis lance un scan complet OWASP ZAP (exploration + attaque active). Le scan est **authentifié** : le script se connecte avec un compte de test et injecte le cookie de session dans chaque requête de ZAP."),
  p("Pour prouver que le scanner détecte vraiment les failles alors que la porte statique empêche tout code vulnérable d'être déployé, les jobs manuels `build:v0-baseline` / `dast:v0-baseline` reconstruisent l'application d'origine depuis le tag `v0-vulnerable` et **échouent si ZAP ne trouve rien**."),
  table(["Alerte ZAP", "Risque", "Faille", "v0", "v1"], [
    ["SQL Injection (param `q`)", "High", "F1", "détectée", "—"],
    ["Cross Site Scripting (Reflected, `q`)", "High", "F2", "détectée", "—"],
    ["Cross Site Scripting (Persistent, `body`)", "High", "F2", "détectée", "—"],
    ["Cross Site Scripting (DOM Based)", "High", "F2", "détectée", "—"],
    ["Absence of Anti-CSRF Tokens", "Medium", "F9", "détectée", "—"],
    ["CSP Header Not Set / Missing Anti-clickjacking", "Medium", "F7", "détectée", "—"],
  ], [44, 11, 9, 18, 18]),
  p(""),
  p("Quatre failles distinctes sont confirmées dynamiquement (F1, F2, F7, F9 — le cahier des charges en demande deux) puis disparaissent : sur v1, **0 High et 0 Medium**, seulement deux alertes Low."),
  h3("Extrait du résumé v0"),
  ...L.code(dastV0),
  h3("Extrait du résumé v1"),
  ...L.code(dastV1),
  ...image(shot("20-zap-rapport-v0.jpg"), F("Rapport HTML ZAP sur v0 (synthèse des alertes).")),
  ...image(shot("21-ci-dast-v1.jpg"), F("Job dast:zap en CI sur v1 : aucune alerte High, le déploiement passe.")),
  ...image(shot("22-ci-dast-v0-baseline.jpg"), F("Job dast:v0-baseline en CI : les failles de v0 sont retrouvées.")),
];

// ---------------------------------------------------------------- 9. observabilité
const s9 = [
  h1("9. Observabilité, détection et réponse à incident"),
  bullets([
    "**Journaux structurés** : une ligne JSON par événement, avec `request_id` (renvoyé dans l'en-tête `X-Request-ID`), `user_id`, chemin et statut — jamais de mot de passe, cookie, e-mail ni contenu de requête (seulement le *nom* du paramètre suspect).",
    "**Métriques de sécurité** : `helpdesk_security_events_total{event}` (tentatives d'injection, échecs de connexion, accès refusés, rejets CSRF, changements de rôle), requêtes et latence, exposées sur un port interne (9100) réservé au namespace `monitoring`.",
    "**Alertes** (`monitoring/helpdesk-monitoring.yaml`) : `HelpdeskInjectionAttempt` (critique), `HelpdeskBruteForce`, `HelpdeskAccessDeniedSpike`, `HelpdeskCSRFFailures`, chacune pointant vers le scénario du plan de réponse.",
  ]),
  ...L.code(L.readEvidence(ev("03-journaux-structures.txt")).slice(0, 4).map((l) => (l.length > 160 ? l.slice(0, 157) + "…" : l))),
  h2("9.1 Exercice : attaque rejouée et plan de réponse"),
  ...L.code(L.readEvidence(ev("09-exercice-incident.txt"), (l) => l.trim().length > 0), 70),
  ...image(shot("30-grafana-securite.jpg"), F("Tableau de bord Grafana « HelpDesk — Sécurité » pendant l'attaque.")),
  ...image(shot("31-alertmanager-alerte.jpg"), F("Alertmanager : HelpdeskInjectionAttempt déclenchée.")),
  p("Le plan complet (rôles, gravités P1–P3, trois scénarios, journal d'incident) est dans `docs/INCIDENT-RESPONSE.md`."),
];

// ---------------------------------------------------------------- 10. critique
const s10 = [
  h1("10. Réflexion critique : ce que nos contrôles ne prouvent pas"),
  bullets([
    "**Un pipeline vert n'est pas une preuve de sécurité.** Aucun outil n'a détecté l'IDOR (F3) : ni le SAST (motifs), ni le DAST (il ne sait pas qu'alice ne doit pas voir le ticket de bob). La logique métier exige des tests dédiés et de la revue humaine.",
    "**Nos propres règles peuvent être fausses.** La règle SAST maison pour F1 ne s'est jamais déclenchée pendant toute une partie du projet (un retour à la ligne invisible en fin d'expression régulière) ; le pipeline v0 échouait quand même grâce aux autres règles, ce qui masquait le défaut. Découvert en rejouant les règles sur v0. Leçon : un contrôle de sécurité se teste comme du code.",
    "**Les scanners ne voient que le connu.** CVE publiées, motifs de secrets reconnaissables : le mot de passe PostgreSQL de v0 n'a pas été détecté par Gitleaks. 35 vulnérabilités de l'image de base n'ont pas encore de correctif et sont tolérées par politique.",
    "**Faux positifs et nuances.** Sur v0, ZAP signale un « Buffer Overflow » sur le titre d'un ticket : c'est en réalité une erreur 500 non gérée (titre trop long pour la colonne), pas un débordement mémoire. La gravité affichée par un outil reste à qualifier par un humain.",
    "**Les chiffres sont des ordres de grandeur** à une date donnée : le nombre de CVE d'une image change chaque semaine, les durées de pipeline dépendent des runners partagés.",
    "**Limites assumées** : pas de limitation de débit (la force brute est détectée, pas empêchée), alertes non routées vers un canal, journaux non centralisés (pas de Loki/SIEM), secrets Kubernetes non chiffrés dans etcd sur le cluster local, cookie `Secure` désactivé pour la démonstration en HTTP local, purge d'historique sans effet sur les clones déjà faits.",
    "**Écarts outillage rencontrés** : l'image officielle Semgrep échoue silencieusement sur les runners GitLab partagés (contourné via pip, `setuptools<81`) ; Kyverno 1.20 a supprimé l'ancien format `ClusterPolicy` (politiques migrées en CEL) ; Gitleaks lisait toutes les branches du clone CI (restreint au commit testé).",
  ]),
];

// ---------------------------------------------------------------- 11. IA + contributions
const s11 = [
  h1("11. Déclaration d'usage de l'IA"),
  p("Conformément au §6 du cahier des charges, nous déclarons avoir utilisé un assistant IA (Claude, Anthropic) pour aider à écrire le code de l'application, la configuration du pipeline et de l'infrastructure, les scripts, la documentation et ce rapport. Ses contributions sont aussi visibles dans l'historique des commits du dépôt."),
  p("Chaque résultat présenté a été validé par exécution : pipelines, scans, tests d'admission, tests réseau et exercice d'incident ont été lancés, et leurs sorties sont conservées dans `docs/evidence/`. L'équipe est responsable du contenu de ce rapport."),
];

// ---------------------------------------------------------------- annexes
const s12 = [
  h1("Annexe — Démonstration live (soutenance)"),
  steps([
    "Pipeline qui bloque : ouvrir les pipelines des branches `demo/v0-gate` et `demo/secret-pushed` (rouges) puis `main` (vert). Option live : pousser une branche avec une clé codée en dur et la regarder échouer.",
    "Application durcie : `kubectl -n helpdesk get pods`, puis `kubectl apply -f k8s/admission-tests/bad-deployment.yaml` → refus Kyverno.",
    "Une détection : rechercher `') OR 1=1--` dans l'application (http://localhost:8088), montrer la ligne JSON avec son request_id puis l'alerte dans Alertmanager (http://localhost:9093).",
    "Non-régression : `scripts/verify-fixes.ps1 -Base http://localhost:8088` → 9 × OK.",
  ]),
];

const doc = new Document({
  creator: "Équipe HelpDesk",
  title: "Rapport de sécurité — HelpDesk",
  styles: L.styles,
  numbering: L.numbering,
  features: { updateFields: true },
  sections: [{
    properties: { page: { size: { width: 11906, height: 16838 }, margin: { top: 1134, bottom: 1134, left: 1134, right: 1134 } } },
    headers: { default: new Header({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, children: [new TextRun({ text: "HelpDesk — rapport de sécurité DevSecOps", size: 16, color: "808080" })] })] }) },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ size: 16, color: "808080", children: ["Page ", PageNumber.CURRENT, " / ", PageNumber.TOTAL_PAGES] })] })] }) },
    children: [cover, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12].flat(Infinity),
  }],
});

fs.mkdirSync(path.dirname(OUT), { recursive: true });
Packer.toBuffer(doc).then((buf) => { fs.writeFileSync(OUT, buf); console.log("written", OUT, buf.length, "bytes"); });
