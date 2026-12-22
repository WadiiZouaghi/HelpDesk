# HelpDesk — projet DevSecOps (ING-5-SSIR)

Système de tickets de support (Flask + PostgreSQL, rôles `user` / `agent` / `admin`, données
personnelles des demandeurs) parti d'une **base volontairement vulnérable** (tag `v0-vulnerable`)
puis sécurisé sur tout son cycle de vie : code, pipeline, secrets, conteneur, orchestrateur,
tests dynamiques, détection et réponse à incident.

> Les tests offensifs se font **uniquement** sur nos propres instances (locale, cluster kind,
> environnement éphémère de CI) — cahier des charges §6.

## Démarrage rapide

### Local (Docker Compose)
```powershell
.\scripts\new-env.ps1          # génère .env (secrets aléatoires, jamais versionné)
docker compose up -d --build   # http://localhost:5000
.\scripts\verify-fixes.ps1     # rejoue F1-F9 : doit afficher 9 x OK
```

### Cluster Kubernetes durci (kind)
```powershell
.\scripts\deploy-kind.ps1      # kind + Calico + Kyverno + Prometheus/Grafana + application
```
| Service | URL |
|---------|-----|
| HelpDesk | http://localhost:8088 |
| Grafana (tableau « HelpDesk — Sécurité ») | http://localhost:3000 |
| Prometheus | http://localhost:9090 |
| Alertmanager | http://localhost:9093 |

Comptes de démonstration (fictifs, créés seulement si `SEED_DEMO_DATA=true`) :
`admin/admin123`, `agent1/agent123`, `alice/alice123`, `bob/bob123`.

## Ce qui est démontré (socle §4.8)

| Exigence | Où |
|----------|----|
| Application vulnérable (≥ 4 failles) + modèle de menace | `docs/FLAWS.md` (F1-F9), `docs/THREAT-MODEL.md`, tag `v0-vulnerable` |
| Conteneur sécurisé | `Dockerfile` : distroless, non-root (65532), multi-étapes, 112 Mo, 0 HIGH/CRITICAL corrigeable |
| Étape de sécurité bloquante | `.gitlab-ci.yml` + `SECURITY-POLICY.md` : SAST, SCA, secrets, image, IaC, DAST |
| Gestion des secrets | injection à l'exécution, rotation puis purge d'historique : `docs/SECRETS-INCIDENT.md` |
| Déploiement orchestré et durci | `k8s/` : RBAC minimal, securityContext restrictif, NetworkPolicy deny-all + flux ciblés, Kyverno en Enforce, PSA `restricted` |
| Tests dynamiques | `scripts/dast/run_zap.py` : ZAP authentifié sur environnement éphémère (job `dast:zap`) + baseline v0 |
| Détection à l'exécution | journaux JSON corrélés (`request_id`), métriques `helpdesk_security_events_total`, alertes `monitoring/` |
| Plan de réponse à incident | `docs/INCIDENT-RESPONSE.md` |

## Structure

```
app/                  application Flask (observability.py = journaux/métriques, security.py = CSRF, en-têtes, détection)
docker/entrypoint.py  démarrage du conteneur (attente DB, schéma, gunicorn)
k8s/                  manifestes durcis, politiques Kyverno, tests d'admission volontairement non conformes
monitoring/           kube-prometheus-stack, PodMonitor, alertes de sécurité, tableau Grafana
scripts/              new-env, verify-fixes, deploy-kind, dast/ (scan ZAP)
docs/                 failles, modèle de menace, incident secrets, plan de réponse, preuves (evidence/)
```

## Usage d'outils d'IA
Conformément au §6, l'usage d'un assistant IA (Claude) est déclaré dans le rapport : ce qu'il a
produit et ce que l'équipe a vérifié.
