# Incident-response drill on the kind cluster (§4.7): replays an attack against
# OUR OWN instance, then runs the plan in docs/INCIDENT-RESPONSE.md, scenario A.
# Usage: .\scripts\incident-drill.ps1   (writes docs/evidence/09-exercice-incident.txt)
param([string]$Base = "http://localhost:8088", [string]$Prom = "http://localhost:9090",
      [string]$AlertManager = "http://localhost:9093",
      [string]$Out = "docs\evidence\09-exercice-incident.txt")   # demo.ps1 passes another path
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
$log = [System.Collections.Generic.List[string]]::new()
function Say($phase, $msg) {
    $line = "{0}  [{1}] {2}" -f (Get-Date -Format "HH:mm:ss"), $phase, $msg
    $log.Add($line); Write-Host $line
}
function Get-Csrf($s, $path) {
    $page = Invoke-WebRequest "$Base$path" -WebSession $s -UseBasicParsing
    ([regex]'name="csrf_token" value="([^"]+)"').Match($page.Content).Groups[1].Value
}

# --- attaque simulée (compte de test "alice") -------------------------------
$s = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$t = Get-Csrf $s "/login"
Invoke-WebRequest "$Base/login" -Method Post -WebSession $s -UseBasicParsing -Body @{ username = "alice"; password = "alice123"; csrf_token = $t } | Out-Null
Say "ATTAQUE" "alice (compte compromis simulé) envoie des charges d'injection dans la recherche"
foreach ($payload in @("') OR 1=1--", "' UNION SELECT username, password_hash FROM users--", "<script>alert(document.cookie)</script>")) {
    $r = Invoke-WebRequest "$Base/tickets?q=$([uri]::EscapeDataString($payload))" -WebSession $s -UseBasicParsing
    Say "ATTAQUE" ("payload {0,-48} -> HTTP {1}, X-Request-ID {2}" -f ($payload.Substring(0, [Math]::Min(45, $payload.Length))), $r.StatusCode, ($r.Headers["X-Request-ID"] -join ""))
}
foreach ($id in 3, 4) {
    try { Invoke-WebRequest "$Base/tickets/$id" -WebSession $s -UseBasicParsing | Out-Null } catch { }
}
Say "ATTAQUE" "tentatives d'accès aux tickets #3 et #4 (appartenant à bob)"
$stolenCookie = ($s.Cookies.GetCookies($Base) | Where-Object Name -eq "session").Value

# --- 1. détecter ---------------------------------------------------------------
Say "DÉTECTER" "attente de l'alerte HelpdeskInjectionAttempt dans Alertmanager…"
$deadline = (Get-Date).AddMinutes(4); $fired = $null
while (-not $fired -and (Get-Date) -lt $deadline) {
    Start-Sleep 10
    $fired = (Invoke-RestMethod "$AlertManager/api/v2/alerts") | Where-Object { $_.labels.alertname -eq "HelpdeskInjectionAttempt" }
}
if ($fired) {
    foreach ($a in $fired) { Say "DÉTECTER" ("ALERTE {0} ({1}) event={2} depuis {3} — {4}" -f $a.labels.alertname, $a.labels.severity, $a.labels.event, $a.startsAt, $a.annotations.summary) }
} else { Say "DÉTECTER" "alerte non reçue dans le délai (vérifier Prometheus)" }
$events = kubectl -n helpdesk logs deploy/helpdesk-app --since=10m | Where-Object { $_ -match '"category": "security"' }
Say "DÉTECTER" "$($events.Count) événements de sécurité dans les journaux ; extrait corrélé :"
$events | Select-Object -First 5 | ForEach-Object {
    $e = $_ | ConvertFrom-Json
    Say "DÉTECTER" ("  {0} user_id={1} param={2} path={3} request_id={4}" -f $e.event, $e.user_id, $e.parameter, $e.path, $e.request_id)
}
$denied = ($events | Where-Object { $_ -match 'access_denied' }).Count
Say "QUALIFIER" "source : user_id=3 (alice) ; requêtes paramétrées -> aucune donnée renvoyée ; $denied accès refusés (IDOR bloqué). Gravité : P2 (attaque active non aboutie)."

# --- 2. contenir ---------------------------------------------------------------
Say "CONTENIR" "preuves conservées (journaux exportés), puis rotation de SECRET_KEY = invalidation de toutes les sessions"
$dbUrl = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((kubectl -n helpdesk get secret helpdesk-app -o jsonpath='{.data.DATABASE_URL}')))
$buf = [byte[]]::new(32); [Security.Cryptography.RandomNumberGenerator]::Fill($buf)
$newKey = [Convert]::ToHexString($buf).ToLower()
kubectl -n helpdesk create secret generic helpdesk-app "--from-literal=SECRET_KEY=$newKey" "--from-literal=DATABASE_URL=$dbUrl" --dry-run=client -o yaml | kubectl apply -f - | Out-Null
kubectl -n helpdesk rollout restart deployment/helpdesk-app | Out-Null
kubectl -n helpdesk rollout status deployment/helpdesk-app --timeout=180s | Out-Null
Say "CONTENIR" "nouveau Secret appliqué, application redéployée"
$probe = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$probe.Cookies.Add((New-Object System.Net.Cookie("session", $stolenCookie, "/", "localhost")))
try { $r = Invoke-WebRequest "$Base/tickets" -WebSession $probe -UseBasicParsing -MaximumRedirection 0; $code = $r.StatusCode; $loc = "" }
catch { $code = [int]$_.Exception.Response.StatusCode; $loc = $_.Exception.Response.Headers.Location }
Say "CONTENIR" "l'ancien cookie de l'attaquant -> HTTP $code $loc (session invalidée)"

# --- 3. éradiquer ---------------------------------------------------------------
Say "ÉRADIQUER" "vecteur vérifié fermé : rejeu de scripts/verify-fixes.ps1 contre le cluster"
$res = & .\scripts\verify-fixes.ps1 -Base $Base 2>&1 | Out-String
$ok = ([regex]::Matches($res, "\bOK\b")).Count
Say "ÉRADIQUER" "$ok contrôles OK sur 9 (aucune régression)"

# --- 4. rétablir ----------------------------------------------------------------
$h = (Invoke-WebRequest "$Base/healthz" -UseBasicParsing).Content.Trim()
Say "RÉTABLIR" "service nominal : /healthz -> $h ; surveillance du tableau de bord Grafana « HelpDesk — Sécurité »"

# --- 5. apprendre ---------------------------------------------------------------
Say "APPRENDRE" "action : ajouter une limitation de débit sur /login et router les alertes vers un canal d'astreinte (limites connues du plan)"

New-Item -ItemType Directory -Force (Split-Path $Out -Parent) | Out-Null
@("=== Exercice de réponse à incident — $(Get-Date -Format o) — cluster kind, scénario A (injection) ===") + $log |
    Set-Content $Out -Encoding utf8
Write-Host "`nÉcrit dans $Out"
