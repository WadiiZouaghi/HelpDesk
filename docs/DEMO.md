# Live demo — cheat sheet (Team SecureShift)

Three things shown live, about **8–10 minutes** in total:
**1. a pipeline that blocks · 2. a hardened application · 3. one detection.**
Everything runs against our own instances (local kind cluster, our GitLab project).

## Before the defense

| When | What |
|---|---|
| Day before | Run the whole demo once (`.\scripts\demo.ps1`), then `.\scripts\demo.ps1 -Part cleanup`. |
| T-30 min | Start Docker Desktop, then `.\scripts\deploy-kind.ps1` (15–20 min, needs Internet). |
| T-10 min | `.\scripts\demo.ps1 -Part check`: every line must be **OK**. It copies the Grafana password to the clipboard. |
| T-10 min | Do **not** fire test attacks after this point: the alert must be visibly new during the demo. |
| T-5 min | Open the browser tabs below and sign in. Make the terminal font large (Ctrl + +). |

Browser tabs, in this order:

1. GitLab pipelines: https://gitlab.com/zouaghi.wadii69/helpdesk-devsecops/-/pipelines
2. The app: http://localhost:8088 (test account `alice` / `alice123`)
3. Grafana: http://localhost:3000 (user `admin`, password in the clipboard) → dashboard **HelpDesk — Sécurité**, last 15 min, refresh 10 s
4. Alertmanager: http://localhost:9093

## During the defense

Run `.\scripts\demo.ps1`. It pauses before every step: press **Enter** when you have finished talking.
To show one part only: `-Part pipeline`, `-Part hardened` or `-Part detection`.

### 1. A pipeline that blocks (~3 min)

| Step | Show | Say |
|---|---|---|
| Pipelines page | `main` green; `demo/v0-gate` and `demo/secret-pushed` red | “The security stage is a real gate: old vulnerable code and a committed `.env` are both blocked.” |
| Live commit | a key hard-coded on a new branch `demo/live-secret-HHMM` | “A random test value, used nowhere.” |
| Local Gitleaks | finding printed with the value **REDACTED** | “Same tool and rules as CI; the secret never appears in the logs.” |
| Push (answer **y**) | new pipeline: `secrets:gitleaks` red, later stages skipped | “Build, image scan and DAST never run. Main is untouched.” |
| — | — | “In real life: revoke the key first, then purge history.” |

The pipeline takes 1–2 min to start on the runner: move on to part 2 and come back to the tab at the end.

### 2. A hardened application (~3 min)

| Step | Show | Say |
|---|---|---|
| Pods | `runAsNonRoot=true uid=65532 roRootFS=true drop=[ALL]`, limits | “Distroless image, non-root, read-only, no capabilities, no service-account token.” |
| bad-deployment | **denied** by Kyverno | “Refused at creation, not only its pods.” |
| bad-pod | **denied** (PSA restricted + Kyverno) | “Privileged root pod: impossible in this namespace.” |
| Network | app → db OK; app → Internet blocked | “Default-deny, then only the flows we need.” |
| Inside the container | `sh` not found; writing `/app/backdoor.py` → read-only; uid 65532 | “No shell to land in, nothing to modify.” |
| Headers | CSP, `X-Frame-Options: DENY`, nosniff, cookie `HttpOnly; SameSite=Lax` | “The browser-side defences.” |

The 9 fix checks (`verify-fixes.ps1`) are not run here: their payloads would trip the alert before part 3. They run in part 3 during the response (eradicate step).

### 3. One detection (~3 min)

| Step | Show | Say |
|---|---|---|
| Attack | payloads → HTTP 200 with a `request_id`, bob’s tickets → 403 | “The app answers normally and returns no data.” |
| Logs | JSON events `sqli_attempt`, `xss_attempt`, `access_denied` with `user_id=3` | “One line per event, no password or payload; `request_id` ties it all together.” |
| Alert | `HelpdeskInjectionAttempt [critical]` after ~20–60 s; Grafana spike | “Attack to alert in seconds; the alert points to the runbook.” |
| Containment (optional, **y**) | `SECRET_KEY` rotated, old cookie → 302 `/login`, then 9 / 9 fix checks OK | “Everyone is logged out, attacker included; the vector is verified closed.” |

A recorded run of the whole demo is in `livrables/HelpDesk_Live_Demo.mp4` (re-record with `.\scripts\record-demo.ps1`).

## If something fails live

Stay calm and switch to the evidence. Each failure has its fallback:

| Problem | Fallback |
|---|---|
| No Internet / GitLab slow | Slide “The pipeline really blocks” + `docs/evidence/` screenshots 10–16 |
| Cluster not up | Slides “Kubernetes” and “Detection”; `docs/evidence/08-kubernetes.txt`, screenshots 15, 16, 30, 31 |
| Alert does not fire | Grafana spike + slide “Attack to alert in about 20 seconds” (`docs/evidence/09-exercice-incident.txt`). Honest explanation: Prometheus must have scraped once before the attack. |

## After the defense

```powershell
.\scripts\demo.ps1 -Part cleanup
```

Then free the memory: `kind delete cluster --name devsecops`.
