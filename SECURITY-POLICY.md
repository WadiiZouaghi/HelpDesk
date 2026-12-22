# Politique de sécurité du pipeline (blocage)

Exigence §4.3 : documenter **quelle gravité casse le build, quelles exceptions sont tolérées et
sous quelle échéance**. Un seuil arbitraire est pénalisé : chaque choix est justifié ici.

## 1. Seuils de blocage

| Gravité | Décision | Justification |
|---------|----------|---------------|
| **CRITICAL** | **Bloque** | Exploitable à distance, souvent sans authentification. Aucune mise en production tolérée. |
| **HIGH** | **Bloque** | Impact fort (RCE, fuite de données, élévation de privilèges). Correction avant fusion. |
| MEDIUM | Avertit | Risque contextuel : traité comme dette suivie, pour éviter qu'un build toujours rouge ne finisse par être ignoré. |
| LOW / INFO | Avertit | Majoritairement du bruit ; revue périodique. |

**Pourquoi HIGH et pas seulement CRITICAL** : sur cette application, les failles qui comptent
(injection, contrôle d'accès, dépendances à RCE) ressortent en HIGH chez plusieurs outils. Bloquer
uniquement sur CRITICAL aurait laissé passer l'essentiel de notre surface d'attaque (v0 : 5 HIGH /
0 CRITICAL sur les dépendances).

**Pourquoi pas MEDIUM** : les MEDIUM (durcissements mineurs, dépendances transitives) rendraient
le build rouge en permanence ; on préfère un signal net et respecté.

## 2. Vulnérabilités sans correctif publié (`--ignore-unfixed`)

Les scans de dépendances et d'image ne bloquent que sur les vulnérabilités **pour lesquelles un
correctif existe**. Justification : un build rouge doit pointer vers une action possible.
L'image de base distroless Debian 13 compte 35 HIGH **sans correctif publié** (0 corrigeable) ;
bloquer dessus empêcherait tout déploiement sans rien améliorer.

Garde-fous : base **minimale** (pas de shell ni de gestionnaire de paquets, donc peu de composants
atteignables), reconstruction régulière de l'image pour récupérer les correctifs dès leur
publication, et passage en bloquant automatique dès qu'un correctif sort (le CVE redevient
« fixed » et casse le build).

## 3. Règles par contrôle

| Contrôle | Outil | Casse le build si… |
|----------|-------|--------------------|
| SAST | Semgrep | une règle maison (`.semgrep.yml`) se déclenche. Les packs communautaires `p/python`, `p/flask`, `p/security-audit` tournent en **indicatif** : ils dépendent du registre semgrep.dev (indisponibilité ≠ échec de sécurité) et leurs résultats sont revus ; c'est ainsi que F8 a été découverte. Toute exclusion `# nosemgrep` doit être justifiée en commentaire. |
| SCA | Trivy fs | dépendance HIGH/CRITICAL corrigeable. |
| Secrets | Gitleaks | **tout** secret détecté dans le dépôt **ou n'importe quel commit de l'historique** (clone complet). Tolérance zéro ; valeurs caviardées. |
| Image | Trivy image | HIGH/CRITICAL corrigeable, secret embarqué, ou mauvaise configuration HIGH (dont exécution root). |
| IaC | Trivy config | mauvaise configuration HIGH/CRITICAL dans le Dockerfile ou les manifestes Kubernetes. `k8s/admission-tests/` est exclu : ces fichiers sont **volontairement** non conformes pour prouver le rejet par Kyverno. |
| DAST | OWASP ZAP (authentifié) | une alerte de risque **High** subsiste sur l'environnement éphémère. Les alertes Medium sont publiées dans le rapport et suivies. |

## 4. Exceptions tolérées

Une exception n'est acceptée que si elle est **documentée, justifiée et datée** :

- vulnérabilité : ligne dans `.trivyignore` avec justification et date de réévaluation ;
- SAST : annotation `# nosemgrep: <règle>` + commentaire expliquant pourquoi le code est sûr
  (seule exception active : `app/auth.py`, la redirection est validée par `is_safe_redirect()`) ;
- **aucune exception pour les secrets** : un secret se révoque et se purge
  (`docs/SECRETS-INCIDENT.md`), il ne se met pas en liste blanche.

| Gravité de l'exception | Échéance maximale de réévaluation |
|------------------------|-----------------------------------|
| CRITICAL | 7 jours |
| HIGH | 30 jours |

Une exception sans échéance est interdite ; à expiration le pipeline doit de nouveau échouer.

## 5. Exception de conception : la baseline DAST v0

Le DAST doit d'abord **retrouver** les failles, mais la porte statique empêche tout code vulnérable
d'atteindre le déploiement. Les jobs manuels `build:v0-baseline` / `dast:v0-baseline` résolvent ce
paradoxe : ils reconstruisent l'application d'origine depuis le tag `v0-vulnerable` dans un
environnement éphémère isolé, et échouent si ZAP **ne trouve rien** (`--mode expect-findings`).
Cette image n'est jamais déployée ailleurs que dans ce job.

## 6. État attendu

- tag `v0-vulnerable` : les 4 contrôles statiques échouent (preuve que la porte est bloquante) ;
- `main` (v1) : pipeline **vert de bout en bout**, DAST compris, sans exception active hors
  l'annotation documentée ci-dessus.

## 7. Ce que ces contrôles ne prouvent PAS

- Un pipeline vert ne prouve pas l'absence de faille : SAST et DAST ne voient ni la logique métier
  ni l'IDOR (F3 n'a été attrapée par aucun outil).
- Les scanners ne connaissent que le **connu** : CVE publiées, motifs de règles, secrets au format
  reconnaissable (le mot de passe DB de v0 n'a pas été détecté par Gitleaks).
- Nos règles maison peuvent elles-mêmes être fausses : la règle F1 n'a jamais fonctionné jusqu'à
  ce qu'on la teste contre v0. Une règle de sécurité doit être **testée** comme du code.
