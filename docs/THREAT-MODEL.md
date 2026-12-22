# Modèle de menace — HelpDesk (méthode STRIDE)

Exigence §4.2 : modèle de menace et cartographie de référence OWASP Top 10 (édition en vigueur).

## 1. Système

Système de tickets de support à trois rôles :
- **user** : crée, consulte et commente **ses** tickets ;
- **agent** : traite tous les tickets, change les statuts ;
- **admin** : gère les comptes et les rôles.

**Données sensibles** : hachés de mots de passe, données personnelles des demandeurs (e-mail,
téléphone, CIN, RIB cités dans les tickets), contenu des tickets.

## 2. Actifs
1. Comptes, hachés de mots de passe et sessions.
2. Données personnelles contenues dans les tickets.
3. Intégrité des rôles (séparation user / agent / admin).
4. Secrets : `SECRET_KEY` (signe les sessions), mot de passe PostgreSQL.
5. Chaîne de livraison : dépôt, pipeline, image, cluster.
6. Disponibilité du service.

## 3. Flux de données et frontières de confiance

```
           TB1 (Internet → cluster)            TB2 (app → base)
 Navigateur ──HTTP :8088──▶ [Service NodePort] ──▶ [Pod app] ──5432──▶ [Pod PostgreSQL]
 user/agent/admin                                   │   │                (PVC)
                                                    │   └─9100 metrics──▶ [Prometheus] (TB3, ns monitoring)
                                                    └─ journaux JSON ──▶ kubectl logs / collecte
 Développeur ──git push──▶ [GitLab] ──▶ [Pipeline CI] ──▶ [Registre d'images] ──▶ [Cluster]   (TB4 chaîne de livraison)
```
- **TB1** : toute entrée navigateur est non fiable.
- **TB2** : requêtes SQL — paramétrées, réseau limité par NetworkPolicy au seul pod applicatif.
- **TB3** : télémétrie — les journaux ne contiennent jamais de donnée sensible ; métriques sur un port interne réservé au namespace `monitoring`.
- **TB4** : chaîne de livraison — tout ce qui atteint le cluster a passé les contrôles du pipeline.

## 4. Analyse STRIDE

| STRIDE | Menace | Faille liée | Contre-mesure en place |
|--------|--------|-------------|------------------------|
| **S**poofing | Forger une session admin avec la `SECRET_KEY` divulguée | F5 | Clé injectée à l'exécution, rotation, purge d'historique ; rôle relu en base à chaque requête |
| **S**poofing | Force brute / bourrage d'identifiants | — | Hachage PBKDF2 ; détection `login_failed` + alerte `HelpdeskBruteForce` (pas de limitation de débit : limite assumée) |
| **T**ampering | Injection SQL modifiant/lisant la base | F1 | Requêtes paramétrées ; règle SAST ; détection `sqli_attempt` |
| **T**ampering | XSS stocké modifiant la page des agents | F2 | Auto-échappement Jinja2, CSP `script-src 'self'` ; SAST + DAST |
| **T**ampering | Requête intersite (CSRF) au nom d'un utilisateur connecté | F9 | Jeton CSRF par session, `SameSite=Lax` |
| **T**ampering | Image ou dépendance piégée dans la chaîne de livraison | F6 | SCA + scan d'image bloquants, versions figées, Kyverno interdit `:latest` |
| **R**epudiation | Changement de rôle ou de statut non traçable | — | Événements d'audit JSON (`role_changed` avec acteur et cible, `request_id`) |
| **I**nformation disclosure | IDOR : lecture des tickets d'autrui | F3 | Contrôle d'accès objet (403) + alerte `HelpdeskAccessDeniedSpike` |
| **I**nformation disclosure | Traces de pile / console de debug | F7 | gunicorn sans debugger, pages d'erreur génériques, image sans shell |
| **I**nformation disclosure | Secrets dans le dépôt ou l'image | F5, F7 | Gitleaks sur tout l'historique, `.dockerignore`, scan d'image (secrets) |
| **I**nformation disclosure | Pod compromis lisant l'API Kubernetes ou la base | — | Aucun jeton de service monté, ServiceAccount sans droit, NetworkPolicy deny-all |
| **D**enial of service | Requêtes coûteuses, épuisement mémoire | — | Limites CPU/mémoire obligatoires (Kyverno), sondes de vie ; pas de rate limiting (limite) |
| **E**levation of privilege | S'inscrire comme admin | F4 | Rôle forcé côté serveur ; règle SAST maison |
| **E**levation of privilege | Évasion de conteneur vers le nœud | F7 | Non-root, `allowPrivilegeEscalation: false`, capabilities `drop: ALL`, seccomp `RuntimeDefault`, système de fichiers en lecture seule, PSA `restricted` + Kyverno |
| **E**levation of privilege | Redirection ouverte servant au phishing d'identifiants | F8 | Validation des destinations `?next=` |

## 5. Cartographie OWASP Top 10 — édition 2025 (2021 entre parenthèses)

| OWASP 2025 | Couvert par |
|------------|-------------|
| A01 Broken Access Control (A01) | F3 IDOR, F4 mass assignment, F8 redirection ouverte, F9 CSRF |
| A02 Security Misconfiguration (A05) | F7 conteneur, debug, en-têtes ; manifestes K8s contrôlés (IaC + Kyverno) |
| A03 Software Supply Chain Failures (A06/A08) | F6 dépendances ; pipeline, image figée, scan d'image |
| A04 Cryptographic Failures (A02) | F5 clé de signature en dur |
| A05 Injection (A03) | F1 SQLi, F2 XSS |
| A06 Insecure Design (A04) | F4 (privilège accepté depuis la requête) |
| A07 Authentication Failures (A07) | sessions forgeables (F5) ; pas de limitation de débit (limite) |
| A08 Software or Data Integrity Failures (A08) | porte de sécurité bloquante, purge d'historique |
| A09 Security Logging & Alerting Failures (A09) | journaux structurés, métriques, alertes, plan de réponse |
| A10 Mishandling of Exceptional Conditions (—) | v0 exposait les erreurs SQL ; v1 : pages d'erreur génériques |

> À vérifier sur owasp.org avant la soutenance : intitulés exacts de l'édition 2025.
