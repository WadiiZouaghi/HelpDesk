# Plan de réponse à incident — HelpDesk (§4.7)

Cycle suivi : **détecter → contenir → éradiquer → rétablir → apprendre** (inspiré du NIST SP 800-61).

## 0. Rôles et outils

| Rôle | Responsabilité (équipe de 3-4 : un rôle peut cumuler) |
|------|---------------------------------------------------------|
| Coordinateur d'incident | décide, horodate le journal d'incident, communique |
| Analyste | qualifie l'alerte, corrèle journaux et métriques |
| Opérateur plateforme | applique le confinement et la remédiation sur le cluster |

| Outil | Usage |
|-------|-------|
| Alertmanager — http://localhost:9093 | réception des alertes `HelpdeskInjectionAttempt`, `HelpdeskBruteForce`, `HelpdeskAccessDeniedSpike`, `HelpdeskCSRFFailures` |
| Grafana — tableau « HelpDesk — Sécurité » | volume et nature des événements |
| `kubectl -n helpdesk logs deploy/helpdesk-app` | journaux JSON (`event`, `request_id`, `user_id`, `remote_addr`, `path`) |
| `kubectl`, NetworkPolicy, Secrets | confinement et rotation |

Gravité : **P1** compromission avérée (données exfiltrées, compte admin usurpé) · **P2** attaque
active non aboutie mais persistante · **P3** tentative isolée bloquée.

## Scénario A — Tentative d'injection (SQL / XSS)

### 1. Détecter
- Alerte `HelpdeskInjectionAttempt` (critical) : `increase(helpdesk_security_events_total{event=~"sqli_attempt|xss_attempt"}[2m]) > 0`.
- Corréler : récupérer les `request_id` et la source dans les journaux.
  ```powershell
  kubectl -n helpdesk logs deploy/helpdesk-app --since=15m | Select-String '"category": "security"'
  ```
- Qualifier : quel `user_id` ? quelle `remote_addr` ? la requête a-t-elle abouti (statut HTTP de
  la ligne `http_request` portant le même `request_id`) ? Les requêtes paramétrées rendent
  l'injection SQL inopérante : par défaut **P3**, sauf indice contraire (statut 500, volume, compte admin).

### 2. Contenir
- Compte authentifié en cause → le neutraliser : rétrograder/désactiver depuis `/admin/users`, et
  **invalider toutes les sessions** en faisant tourner `SECRET_KEY` :
  ```powershell
  kubectl -n helpdesk create secret generic helpdesk-app --from-literal=SECRET_KEY=<nouvelle> `
      --from-literal=DATABASE_URL=<inchangée> --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n helpdesk rollout restart deployment/helpdesk-app
  ```
- Source externe persistante → bloquer l'adresse en entrée (NetworkPolicy `ipBlock` avec `except`,
  ou règle au niveau de l'ingress/WAF en production).
- Conserver les preuves **avant** toute modification : exporter les journaux de la fenêtre.

### 3. Éradiquer
- Vérifier que le vecteur est fermé : relancer `scripts/verify-fixes.ps1` et le DAST.
- Si un nouveau vecteur est trouvé : correctif + test de non-régression + pipeline complet
  (la porte SAST/DAST empêche de redéployer une version vulnérable).

### 4. Rétablir
- Redéployer la version corrigée (`rollout status`), contrôler `/healthz`, surveiller le tableau
  de bord pendant 30 min (le compteur doit redescendre à 0).

### 5. Apprendre
- Revue sans blâme sous 5 jours : chronologie, cause racine, ce qui a bien/mal fonctionné, actions
  (règle de détection à ajouter, seuil d'alerte à ajuster…), mise à jour de ce plan.

## Scénario B — Force brute / bourrage d'identifiants
- Détecter : `HelpdeskBruteForce` (> 10 échecs en 5 min) ; regrouper les `login_failed` par `remote_addr`.
- Contenir : bloquer la source ; forcer la réinitialisation des comptes ciblés.
- Éradiquer : ajouter une limitation de débit sur `/login` (non implémentée aujourd'hui — voir limites).

## Scénario C — Accès anormal (énumération d'objets / IDOR, CSRF)
- Détecter : `HelpdeskAccessDeniedSpike` (> 5 refus en 5 min) ou `HelpdeskCSRFFailures`.
- Qualifier : un `user_id` qui parcourt des identifiants de tickets séquentiels = énumération.
- Contenir : suspendre le compte, invalider les sessions (rotation `SECRET_KEY`).

## Journal d'incident (modèle)

| Heure | Phase | Action / constat | Par |
|-------|-------|------------------|-----|
| | | | |

Le déroulé réel de l'exercice (attaque rejouée sur le cluster) est consigné dans
`docs/evidence/` et repris dans le rapport.

## Limites connues
- Pas de limitation de débit ni de verrouillage de compte : la force brute est détectée, pas empêchée.
- Les alertes ne sont pas routées vers un canal (e-mail, chat) : Alertmanager utilise un récepteur nul en local.
- Pas de centralisation des journaux (Loki/SIEM) : la corrélation se fait avec `kubectl logs`.
- Le détecteur applicatif repose sur des motifs : un encodage inhabituel peut lui échapper
  (la protection réelle reste la requête paramétrée et l'échappement).
