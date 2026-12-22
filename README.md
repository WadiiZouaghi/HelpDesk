<h1 align="center">🎫 HelpDesk — DevSecOps Project</h1>

<p align="center">
  <b>From a deliberately vulnerable app to a hardened, monitored deployment</b><br/>
  <sub>ING-5-SSIR</sub>
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-0d1117?style=for-the-badge&logo=python&logoColor=00ff9c">
  <img alt="Flask" src="https://img.shields.io/badge/Flask-0d1117?style=for-the-badge&logo=flask&logoColor=00ff9c">
  <img alt="PostgreSQL" src="https://img.shields.io/badge/PostgreSQL-0d1117?style=for-the-badge&logo=postgresql&logoColor=00ff9c">
  <img alt="Docker" src="https://img.shields.io/badge/Docker-0d1117?style=for-the-badge&logo=docker&logoColor=00ff9c">
  <img alt="Kubernetes" src="https://img.shields.io/badge/Kubernetes-0d1117?style=for-the-badge&logo=kubernetes&logoColor=00ff9c">
  <img alt="GitLab CI" src="https://img.shields.io/badge/GitLab_CI-0d1117?style=for-the-badge&logo=gitlab&logoColor=00ff9c">
  <img alt="Prometheus" src="https://img.shields.io/badge/Prometheus-0d1117?style=for-the-badge&logo=prometheus&logoColor=00ff9c">
  <img alt="Grafana" src="https://img.shields.io/badge/Grafana-0d1117?style=for-the-badge&logo=grafana&logoColor=00ff9c">
</p>

---

## 📖 Overview

HelpDesk is a support ticketing system built with **Flask** and **PostgreSQL**. It has three roles (`user`, `agent`, `admin`) and handles requesters' personal data.

It started as an **intentionally vulnerable baseline** (tag `v0-vulnerable`) and was then secured across its whole lifecycle: code, pipeline, secrets, container, orchestrator, dynamic testing, detection and incident response.

> ⚠️ Offensive testing is performed **only** on our own instances (local, kind cluster, ephemeral CI environment), as required by §6 of the project specification.

---

## 🔒 Security Lifecycle

```mermaid
flowchart LR
    A[Vulnerable baseline] --> B[Secure code]
    B --> C[Blocking CI checks]
    C --> D[Hardened container]
    D --> E[Hardened cluster]
    E --> F[Detection]
    F --> G[Incident response]
```

---

## 🚀 Quick Start

**Requirements:** Docker, PowerShell, and for the cluster setup, kind and kubectl.

```powershell
git clone https://github.com/WadiiZouaghi/HelpDesk.git
cd HelpDesk
```

### Local (Docker Compose)

```powershell
.\scripts\new-env.ps1          # generates .env (random secrets, never committed)
docker compose up -d --build   # http://localhost:5000
.\scripts\verify-fixes.ps1     # replays F1-F9: should show 9 x OK
```

### Hardened Kubernetes cluster (kind)

```powershell
.\scripts\deploy-kind.ps1      # kind + Calico + Kyverno + Prometheus/Grafana + app
```

| Service | URL |
|---|---|
| HelpDesk | http://localhost:8088 |
| Grafana (dashboard "HelpDesk — Sécurité") | http://localhost:3000 |
| Prometheus | http://localhost:9090 |
| Alertmanager | http://localhost:9093 |

### Demo accounts

Fictitious accounts, created only when `SEED_DEMO_DATA=true`. Never enable this on an exposed instance.

| Username | Password |
|---|---|
| `admin` | `admin123` |
| `agent1` | `agent123` |
| `alice` | `alice123` |
| `bob` | `bob123` |

---

## 🛡️ What Is Demonstrated (core requirements §4.8)

| Requirement | Implementation |
|---|---|
| 🐞 **Vulnerable app and threat model** | [`FLAWS.md`](docs/FLAWS.md) (F1-F9), [`THREAT-MODEL.md`](docs/THREAT-MODEL.md), tag `v0-vulnerable` |
| 🐳 **Secure container** | [`Dockerfile`](Dockerfile): distroless, non-root (65532), multi-stage, 112 MB, 0 fixable HIGH/CRITICAL |
| 🚦 **Blocking security gates** | [`.gitlab-ci.yml`](.gitlab-ci.yml) and [`SECURITY-POLICY.md`](SECURITY-POLICY.md): SAST, SCA, secrets, image, IaC, DAST |
| 🔑 **Secrets management** | Runtime injection, rotation then history purge: [`SECRETS-INCIDENT.md`](docs/SECRETS-INCIDENT.md) |
| ☸️ **Hardened orchestration** | [`k8s/`](k8s/): minimal RBAC, restrictive securityContext, deny-all NetworkPolicy with targeted flows, Kyverno in Enforce mode, PSA `restricted` |
| 🎯 **Dynamic testing** | [`run_zap.py`](scripts/dast/run_zap.py): authenticated ZAP scan on an ephemeral environment (`dast:zap` job) and v0 baseline |
| 📡 **Runtime detection** | Correlated JSON logs (`request_id`), `helpdesk_security_events_total` metrics, alerts in [`monitoring/`](monitoring/) |
| 🚨 **Incident response plan** | [`INCIDENT-RESPONSE.md`](docs/INCIDENT-RESPONSE.md) |

---

## 📂 Project Structure

```text
app/                  Flask app (observability.py = logs/metrics, security.py = CSRF, headers, detection)
docker/entrypoint.py  container startup (wait for DB, schema, gunicorn)
k8s/                  hardened manifests, Kyverno policies, deliberately non-compliant admission tests
monitoring/           kube-prometheus-stack, PodMonitor, security alerts, Grafana dashboard
scripts/              new-env, verify-fixes, deploy-kind, dast/ (ZAP scan)
docs/                 flaws, threat model, secrets incident, response plan, evidence/
```

---

## 🤖 Use of AI Tools

As required by §6, the use of an AI assistant (Claude) is declared in the report, including what it produced and what the team verified.
