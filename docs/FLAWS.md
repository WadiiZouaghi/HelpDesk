# Inventaire et traçabilité des failles — HelpDesk

> Base **volontairement imparfaite** (exigence §4.2). Chaque faille a été documentée
> **avant correction** (emplacement, cause, impact — tag `v0-vulnerable`), puis corrigée dans
> un commit dédié et vérifiée (`scripts/verify-fixes.ps1`, 9/9 OK).
> Toutes les valeurs sensibles de démonstration sont **fictives**.
> Les tests offensifs ne visent que **notre propre instance** (§6 — périmètre et légalité).

## Tableau de synthèse

| ID | Faille | OWASP 2025 (2021) | Détectée par | Corrigée dans | Statut |
|----|--------|-------------------|--------------|---------------|--------|
| F1 | Injection SQL (recherche) | A05 Injection (A03) | SAST (règle maison), revue | `4c674ac` | Corrigée |
| F2 | XSS réfléchi + stocké | A05 Injection (A03) | SAST, DAST (ZAP) | `adb930e` | Corrigée |
| F3 | IDOR sur les tickets | A01 Broken Access Control (A01) | Test manuel (hors portée SAST/DAST) | `4c674ac` | Corrigée |
| F4 | Mass assignment du rôle | A01 / A06 Insecure Design (A01/A04) | SAST (règle maison) | `73afcd7` | Corrigée |
| F5 | Secrets en dur (`SECRET_KEY`, mot de passe DB) | A04 Cryptographic Failures (A02/A05) | Gitleaks | `869d34b` + rotation + purge | Corrigée |
| F6 | Dépendances vulnérables | A03 Software Supply Chain Failures (A06) | SCA (Trivy fs) | `268fe0a` | Corrigée |
| F7 | Conteneur non durci + debug + en-têtes absents | A02 Security Misconfiguration (A05) | IaC + image (Trivy), DAST | `9768d4c`, `797495c` | Corrigée |
| F8 | Redirection ouverte après connexion (`?next=`) | A01 Broken Access Control (A01) | **Découverte** par les règles communautaires Semgrep | `73afcd7` | Corrigée |
| F9 | Absence de jeton anti-CSRF | A01 Broken Access Control (A01) | **Découverte** par le DAST (ZAP) | `adb930e` | Corrigée |

F1–F7 ont été plantées volontairement ; **F8 et F9 ont été trouvées par les outils** — c'est
précisément l'intérêt d'outiller le pipeline : ils ont révélé des faiblesses que nous n'avions
pas listées.

> **Note d'honnêteté (règle SAST F1)** : la première version de la règle Semgrep maison pour F1
> ne se déclenchait jamais (l'expression régulière, écrite en bloc YAML `|`, se terminait par un
> retour à la ligne invisible). Le pipeline v0 échouait quand même grâce aux autres règles, ce qui
> masquait le défaut. Détecté en rejouant les règles sur v0, corrigé dans `e18fd99` : les règles
> maison détectent désormais 4/4 failles de code sur v0 et 0 sur v1.
>
> Vérifier la correspondance OWASP Top 10 **2025** sur owasp.org avant la soutenance ; la colonne
> 2021 est donnée entre parenthèses pour référence.

---

## F1 — Injection SQL dans la recherche de tickets
- **Emplacement (v0)** : `app/tickets.py`, `list_tickets()` — `q` et l'`user_id` concaténés dans la requête (f-string).
- **Cause** : absence de requête paramétrée ; l'entrée devient du code SQL.
- **Impact** : lecture des tickets d'autrui (filtre `owner_id` contourné) ; via `UNION SELECT`, lecture de la table `users` (hachés, e-mails, rôles).
- **Démonstration** : recherche `') OR 1=1--` → alice voit les tickets de bob.
- **Correction** : paramètres liés psycopg (`%(pattern)s`, `%(uid)s`), jokers `LIKE` échappés, terme limité à 100 caractères. Toute tentative est en plus détectée et comptée (`sqli_attempt`).

## F2 — XSS réfléchi et stocké
- **Emplacement (v0)** : `templates/tickets.html` (`{{ q|safe }}`) et `templates/ticket.html` (`{{ c.body|safe }}`).
- **Cause** : le filtre `|safe` désactive l'auto-échappement de Jinja2.
- **Impact** : JavaScript arbitraire dans le navigateur de la victime ; le commentaire stocké vise les agents/admins.
- **Correction** : suppression des deux `|safe` (auto-échappement) ; défense en profondeur par en-tête `Content-Security-Policy` (`script-src 'self'`).

## F3 — IDOR sur l'affichage et les commentaires d'un ticket
- **Emplacement (v0)** : `app/tickets.py`, `view_ticket()` et `add_comment()` — chargement par `id` sans contrôle de propriétaire.
- **Impact** : n'importe quel utilisateur lit les tickets et données personnelles d'autrui (CIN, RIB, e-mail, téléphone).
- **Correction** : `_ticket_for_current_user()` — propriétaire, agent ou admin uniquement, sinon `403` + événement `access_denied` (alerte si rafale).
- **Limite** : ni SAST ni DAST ne détectent ce type de faille (logique métier) → vérifié par test manuel/automatisé dédié.

## F4 — Mass assignment du rôle à l'inscription
- **Emplacement (v0)** : `app/auth.py`, `register()` — `role = request.form.get("role", "user")`.
- **Impact** : un visiteur se crée un compte `admin`.
- **Correction** : rôle forcé à `user` côté serveur ; de plus le rôle est **relu en base à chaque requête** (le cookie n'est jamais cru pour les privilèges).

## F5 — Secrets en dur dans le code et le dépôt
- **Emplacement (v0)** : `app/config.py` (`SECRET_KEY`, URL DB par défaut) et `.env` versionné.
- **Impact** : la clé de signature permet de forger une session admin ; identifiants DB exposés.
- **Correction** : variables d'environnement **obligatoires** (`.env` non versionné en local, Secret Kubernetes au déploiement). Procédure complète « révoquer d'abord, purger ensuite » : `docs/SECRETS-INCIDENT.md`.

## F6 — Dépendances vulnérables
- **Emplacement (v0)** : `requirements.txt` — Flask 2.2.2, Werkzeug 2.2.2, gunicorn 20.1.0 (5 CVE HIGH).
- **Correction** : Flask 3.1.3, Werkzeug 3.1.9, Jinja2 3.1.6, gunicorn 27.0.1, psycopg 3.3.9 → Trivy : 0 HIGH/CRITICAL.

## F7 — Conteneur non durci, debug activé, en-têtes absents
- **Emplacement (v0)** : `Dockerfile` (`python:3.10` complète, root, contexte entier copié, serveur de dev Flask + debugger) ; aucune en-tête de sécurité HTTP.
- **Impact** : surface d'attaque large (908 HIGH/CRITICAL dans l'image), `.env`/`.git` copiés dans l'image, console Werkzeug et traces de pile exposées.
- **Correction** : image multi-étapes **distroless** `python3-debian13:nonroot` (pas de shell), utilisateur 65532, 112 Mo, gunicorn sans debugger, `.dockerignore` strict ; en-têtes CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, cookie `HttpOnly` + `SameSite=Lax` (+ `Secure` hors démo HTTP locale) ; pages d'erreur génériques.

## F8 — Redirection ouverte après connexion *(découverte par Semgrep)*
- **Emplacement (v0)** : `app/auth.py`, `login()` — `redirect(request.args.get("next"))`.
- **Impact** : lien de phishing crédible `https://helpdesk/login?next=https://site-pirate` qui renvoie la victime vers un faux site juste après une vraie connexion.
- **Correction** : `is_safe_redirect()` — seuls les chemins relatifs du même site (`/…`, pas `//…`) sont acceptés.

## F9 — Absence de jeton anti-CSRF *(remontée par ZAP)*
- **Emplacement (v0)** : tous les formulaires POST.
- **Impact** : un site tiers peut faire soumettre à un utilisateur connecté des actions (commentaire, changement de rôle par un admin…).
- **Correction** : jeton aléatoire par session, vérifié en temps constant sur toute requête modifiante (`400` + événement `csrf_failure` sinon) ; cookie `SameSite=Lax` en complément.
