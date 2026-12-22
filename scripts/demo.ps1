# Live demo for the defense (§5): 1) a pipeline that blocks, 2) a hardened
# application, 3) one detection. Runs against OUR OWN instances only.
#
#   .\scripts\demo.ps1 -Part check       # T-15 min: is everything ready?
#   .\scripts\demo.ps1                   # the three parts, pausing before each step
#   .\scripts\demo.ps1 -Part pipeline    # (or hardened / detection) one part only
#   .\scripts\demo.ps1 -Part cleanup     # after the defense: delete the live demo branches
#
# Prerequisite: Docker Desktop running and the cluster deployed (.\scripts\deploy-kind.ps1).
# Cheat sheet: docs/DEMO.md
param(
    [ValidateSet("all", "check", "pipeline", "hardened", "detection", "cleanup")]
    [string]$Part = "all",
    [string]$Base = "http://localhost:8088",
    [string]$Prom = "http://localhost:9090",
    [string]$AlertManager = "http://localhost:9093",
    [string]$Grafana = "http://localhost:3000",
    [string]$Repo = "https://gitlab.com/zouaghi.wadii69/helpdesk-devsecops",
    [switch]$NoPause,
    [int]$Pace = 0,              # recording: wait N s instead of [Enter], refocus the terminal after each page
    [switch]$Yes,                # recording: answer yes to every question
    [string]$Browser = "chrome"  # where pages open (the browser signed in to GitLab)
)
$script:pushedBranch = $null
$ErrorActionPreference = "Continue"
Set-Location (Split-Path $PSScriptRoot -Parent)

function Title($t) {
    Write-Host ""; Write-Host ("=" * 72) -ForegroundColor DarkCyan
    Write-Host "  $t" -ForegroundColor Cyan
    Write-Host ("=" * 72) -ForegroundColor DarkCyan
}
function Step($t) {
    Write-Host ""; Write-Host ">> $t" -ForegroundColor Yellow
    if ($Pace -gt 0) { Start-Sleep $Pace }
    elseif (-not $NoPause) { [void](Read-Host "   [Enter] to run") }
}
Add-Type -Namespace Demo -Name Win -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h);
[DllImport("user32.dll")] public static extern void keybd_event(byte k, byte s, uint f, System.UIntPtr e);
'@ -ErrorAction SilentlyContinue
function Focus-Terminal {
    # the demo window: this console, or the Windows Terminal window titled "HelpDesk demo"
    $h = (@(Get-Process -Id $PID) + @(Get-Process WindowsTerminal -ErrorAction SilentlyContinue) |
          Where-Object { $_.MainWindowHandle -ne 0 -and ($_.Id -eq $PID -or $_.MainWindowTitle -like "*HelpDesk demo*") } |
          Select-Object -First 1).MainWindowHandle
    if (-not $h) { return }
    [Demo.Win]::keybd_event(0x12, 0, 0, [UIntPtr]::Zero); [Demo.Win]::keybd_event(0x12, 0, 2, [UIntPtr]::Zero)   # Alt tap unlocks focus change
    [void][Demo.Win]::SetForegroundWindow($h)
}
function Show-Url($url, [int]$seconds = 8) {
    Cmd "open $url"
    # recording: a bare Chrome app window (no tabs, toolbar or extension icons)
    $browserArgs = if ($Pace -gt 0 -and $Browser -eq "chrome") { @("--app=$url", "--start-maximized") } else { @($url) }
    try { Start-Process $Browser $browserArgs -ErrorAction Stop } catch { Start-Process $url }
    if ($Pace -gt 0) { Start-Sleep $seconds; Focus-Terminal }
}
function Cmd($text) { Write-Host "PS> $text" -ForegroundColor DarkGray }
function Good($t) { Write-Host "   OK  $t" -ForegroundColor Green }
function Bad($t) { Write-Host "   !!  $t" -ForegroundColor Red }
function Say($t) { Write-Host "   $t" }
function Confirm-Yes($q) {
    if ($Yes) { Write-Host "   $q [y/N] y"; return $true }
    if ($NoPause) { Write-Host "   $q [y/N] n (-NoPause)"; return $false }
    (Read-Host "   $q [y/N]") -match '^(y|yes|o|oui)$'
}
function Get-Csrf($s, $path) {
    $page = Invoke-WebRequest "$Base$path" -WebSession $s -UseBasicParsing
    ([regex]'name="csrf_token" value="([^"]+)"').Match($page.Content).Groups[1].Value
}
function Get-InjectionAlerts {
    try {
        (Invoke-RestMethod "$AlertManager/api/v2/alerts?active=true" -TimeoutSec 5) |
            Where-Object { $_.labels.alertname -eq "HelpdeskInjectionAttempt" }
    } catch { @() }
}

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------
function Invoke-Check {
    Title "Pre-flight check"
    $ok = $true
    docker info *> $null
    if ($LASTEXITCODE -eq 0) { Good "Docker is running" } else { Bad "Docker is not running: start Docker Desktop"; return }
    $pods = kubectl -n helpdesk get pods --no-headers 2>$null
    if ($LASTEXITCODE -eq 0 -and $pods) {
        $pods | ForEach-Object { Say $_ }
        if ($pods | Where-Object { $_ -notmatch '\s1/1\s+Running' }) { Bad "some pods are not Running 1/1"; $ok = $false } else { Good "HelpDesk pods running" }
    } else { Bad "no cluster: run .\scripts\deploy-kind.ps1 (about 15-20 min)"; return }
    foreach ($u in @("$Base/healthz", "$Prom/-/ready", "$AlertManager/-/ready", "$Grafana/api/health")) {
        try { Invoke-WebRequest $u -UseBasicParsing -TimeoutSec 5 | Out-Null; Good "reachable  $u" }
        catch { Bad "unreachable  $u"; $ok = $false }
    }
    # The rule uses increase(): Prometheus must have scraped the counters BEFORE the
    # attack, otherwise the first attack is invisible (lesson from the drill).
    try {
        $q = Invoke-RestMethod "$Prom/api/v1/query?query=helpdesk_security_events_total" -TimeoutSec 5
        if ($q.data.result.Count -gt 0) { Good "Prometheus is scraping the app ($($q.data.result.Count) security series)" }
        else { Bad "Prometheus has no helpdesk_security_events_total yet: wait 1 min and re-run"; $ok = $false }
    } catch { Bad "Prometheus query failed"; $ok = $false }
    if (Get-InjectionAlerts) { Bad "HelpdeskInjectionAttempt is ALREADY firing (recent test): wait ~5 min so the live alert is visibly new"; $ok = $false }
    else { Good "no injection alert active (the live one will be new)" }
    $dirty = git status --porcelain --untracked-files=no
    if ($dirty) { Bad "uncommitted changes: part 1 needs a clean working tree"; $ok = $false } else { Good "git working tree clean" }
    $pw = kubectl -n monitoring get secret grafana-admin -o jsonpath='{.data.admin-password}' 2>$null
    if ($pw) {
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($pw)) | Set-Clipboard
        Good "Grafana password copied to the clipboard (user: admin)"
    }
    Write-Host ""
    if ($ok) { Write-Host "READY. Open the browser tabs listed in docs/DEMO.md." -ForegroundColor Green }
    else { Write-Host "NOT READY: fix the lines marked !! and re-run." -ForegroundColor Red }
}

# ---------------------------------------------------------------------------
# 1. A pipeline that blocks
# ---------------------------------------------------------------------------
function Invoke-Pipeline {
    Title "1/3  A pipeline that blocks"
    Say "Already on GitLab: main is green; demo/v0-gate (old vulnerable code) and"
    Say "demo/secret-pushed (committed .env) are red, blocked by the security stage."
    Step "Open the pipelines page"
    Show-Url "$Repo/-/pipelines" 10

    if (git status --porcelain --untracked-files=no) { Bad "uncommitted changes: commit or stash them first"; return }
    $branch = "demo/live-secret-$(Get-Date -Format 'HHmm')"
    Step "Live: a developer hard-codes a session key on a new branch ($branch)"
    $buf = [byte[]]::new(16); [Security.Cryptography.RandomNumberGenerator]::Fill($buf)
    $fake = [Convert]::ToHexString($buf).ToLower()   # fresh random TEST value, used nowhere
    Cmd "git switch -c $branch"
    git switch -c $branch
    New-Item -ItemType Directory -Force demo-leak | Out-Null
    @(
        "# Live demo: a key committed by mistake. Random test value, never used anywhere.",
        "SECRET_KEY = `"$fake`""
    ) | Set-Content demo-leak/settings_local.py -Encoding utf8
    Cmd "Get-Content demo-leak/settings_local.py"
    Get-Content demo-leak/settings_local.py | ForEach-Object { Say $_ }
    git add demo-leak/settings_local.py
    git commit -q -m "demo: session key committed by mistake (the pipeline must fail)"
    Good "committed on $branch"

    Step "Same check the CI runs, locally first: Gitleaks with --redact"
    Cmd "docker run zricethezav/gitleaks:v8.21.2 dir demo-leak --config .gitleaks.toml --redact"
    docker run --rm -v "${PWD}:/repo:ro" zricethezav/gitleaks:v8.21.2 dir /repo/demo-leak `
        --config /repo/.gitleaks.toml --redact --exit-code 1 --verbose --no-banner
    if ($LASTEXITCODE -ne 0) { Good "Gitleaks exit code ${LASTEXITCODE}: secret found, value printed as REDACTED" }

    if (Confirm-Yes "Push $branch to GitLab so the pipeline runs?") {
        Cmd "git push -u origin $branch"
        git push -u origin $branch
        $script:pushedBranch = $branch
        Show-Url "$Repo/-/pipelines?ref=$([uri]::EscapeDataString($branch))" 8
        Say "Watch: secrets:gitleaks fails -> build, image scan and DAST never run."
        Say "Open the job log: the value is shown as REDACTED. main is untouched."
    } else { Say "Not pushed. Show the red demo/secret-pushed pipeline instead." }
    git switch -q main
    Good "back on main (the branch stays for review; -Part cleanup deletes it)"
    Say "Talking point: in real life, REVOKE the key first, then purge history (docs/SECRETS-INCIDENT.md)."
}

# ---------------------------------------------------------------------------
# 2. A hardened application
# ---------------------------------------------------------------------------
function Invoke-Hardened {
    Title "2/3  A hardened application"
    Step "Workloads running, and how they run"
    Cmd "kubectl -n helpdesk get pods"
    kubectl -n helpdesk get pods
    Cmd "securityContext of each pod"
    kubectl -n helpdesk get pods -l app.kubernetes.io/part-of=helpdesk -o jsonpath='{range .items[*]}{.metadata.name}{"\n   runAsNonRoot="}{.spec.securityContext.runAsNonRoot}{"  uid="}{.spec.securityContext.runAsUser}{"  seccomp="}{.spec.securityContext.seccompProfile.type}{"  saToken="}{.spec.automountServiceAccountToken}{"\n   allowPrivilegeEscalation="}{.spec.containers[0].securityContext.allowPrivilegeEscalation}{"  readOnlyRootFilesystem="}{.spec.containers[0].securityContext.readOnlyRootFilesystem}{"  drop="}{.spec.containers[0].securityContext.capabilities.drop}{"\n   limits="}{.spec.containers[0].resources.limits}{"\n"}{end}'

    Step "Admission control: an innocent-looking Deployment (no securityContext, no limits, :latest)"
    Cmd "kubectl apply -f k8s/admission-tests/bad-deployment.yaml"
    kubectl apply -f k8s/admission-tests/bad-deployment.yaml
    if ($LASTEXITCODE -ne 0) { Good "REFUSED at creation by Kyverno" } else { Bad "it was accepted!"; kubectl delete -f k8s/admission-tests/bad-deployment.yaml --wait=false | Out-Null }

    Step "Admission control: a privileged root pod"
    Cmd "kubectl apply -f k8s/admission-tests/bad-pod.yaml"
    kubectl apply -f k8s/admission-tests/bad-pod.yaml
    if ($LASTEXITCODE -ne 0) { Good "REFUSED (Pod Security Admission 'restricted' + Kyverno)" } else { Bad "it was accepted!"; kubectl delete -f k8s/admission-tests/bad-pod.yaml --wait=false | Out-Null }

    Step "Network: default-deny. The app can reach its database, but not the Internet"
    Cmd "kubectl -n helpdesk get networkpolicy"
    kubectl -n helpdesk get networkpolicy
    Cmd "app -> db:5432"
    kubectl -n helpdesk exec deploy/helpdesk-app -- python3 -c "import socket;socket.create_connection(('db',5432),3);print('db:5432 connection OK')"
    Cmd "app -> 1.1.1.1:443"
    kubectl -n helpdesk exec deploy/helpdesk-app -- python3 -c "import socket,sys`ntry: socket.create_connection(('1.1.1.1',443),3); print('connected ?!')`nexcept OSError as e: print('1.1.1.1:443 ->', type(e).__name__, e); sys.exit(1)" 2>$null
    if ($LASTEXITCODE -ne 0) { Good "egress to the Internet BLOCKED" }

    Step "Inside the container: distroless image, no shell, read-only filesystem"
    Cmd "kubectl -n helpdesk exec deploy/helpdesk-app -- sh"
    kubectl -n helpdesk exec deploy/helpdesk-app -- sh 2>&1 | Select-Object -First 1 | ForEach-Object {
        Say ("$_" -replace '^.*(exec: "sh".*)$', 'error: $1')
    }
    Good "no shell to land in"
    Cmd "write a file in /app"
    kubectl -n helpdesk exec deploy/helpdesk-app -- python3 -c "import os`ntry: open('/app/backdoor.py','w')`nexcept OSError as e: print('/app/backdoor.py ->', e.strerror)`nprint('running as uid', os.getuid())" 2>$null | ForEach-Object { Say $_ }

    Step "The application: security headers and session cookie"
    Cmd "Invoke-WebRequest $Base/login"
    $r = Invoke-WebRequest "$Base/login" -UseBasicParsing
    foreach ($h in "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Set-Cookie") {
        if ($r.Headers[$h]) { Say ("{0,-24} {1}" -f $h, (($r.Headers[$h] -join " ") -replace 'session=[^;]+', 'session=…')) }
    }
    Say "(The 9 flaws are re-tested in part 3, during the response: they would trip the alert here.)"
}

# ---------------------------------------------------------------------------
# 3. One detection
# ---------------------------------------------------------------------------
function Invoke-Detection {
    Title "3/3  One detection"
    Step "Open Grafana (dashboard 'HelpDesk - Sécurité') and Alertmanager"
    Show-Url "$Grafana/d/helpdesk-security?from=now-15m&to=now&refresh=10s" 6
    Show-Url "$AlertManager/#/alerts" 4
    $preexisting = @(Get-InjectionAlerts).Count -gt 0
    if ($preexisting) { Say "(note: an injection alert is already active from an earlier run)" }

    Step "Attack: test account alice sends injection payloads, then tries bob's tickets"
    $s = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $t = Get-Csrf $s "/login"
    Invoke-WebRequest "$Base/login" -Method Post -WebSession $s -UseBasicParsing -Body @{ username = "alice"; password = "alice123"; csrf_token = $t } | Out-Null
    $start = Get-Date
    foreach ($payload in @("') OR 1=1--", "' UNION SELECT username, password_hash FROM users--", "<script>alert(document.cookie)</script>")) {
        $r = Invoke-WebRequest "$Base/tickets?q=$([uri]::EscapeDataString($payload))" -WebSession $s -UseBasicParsing
        Say ("{0,-52} -> HTTP {1}  request_id {2}" -f $payload, $r.StatusCode, ($r.Headers["X-Request-ID"] -join ""))
    }
    foreach ($id in 3, 4) {
        try { Invoke-WebRequest "$Base/tickets/$id" -WebSession $s -UseBasicParsing | Out-Null; Say "GET /tickets/$id -> 200 ?!" }
        catch { Say ("GET /tickets/$id (bob's ticket)                       -> HTTP {0}" -f [int]$_.Exception.Response.StatusCode) }
    }
    Good "attack sent at $($start.ToString('HH:mm:ss')); the app answered normally and returned no data"

    Step "Logs: one JSON line per security event, tied by request_id (no password, cookie or payload)"
    $since = $start.AddSeconds(-5).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Cmd "kubectl -n helpdesk logs deploy/helpdesk-app --since-time=$since | security events"
    kubectl -n helpdesk logs deploy/helpdesk-app --since-time=$since | Where-Object { $_ -match '"category": "security"' } | ForEach-Object {
        $e = $_ | ConvertFrom-Json
        Say ("{0,-15} user_id={1}  path={2,-12} request_id={3}" -f $e.event, $e.user_id, $e.path, $e.request_id)
    }

    Step "Alert: wait for HelpdeskInjectionAttempt in Alertmanager (usually ~20-60 s)"
    $deadline = (Get-Date).AddMinutes(4); $fired = $null
    while (-not $fired -and (Get-Date) -lt $deadline) {
        Start-Sleep 5
        # compare in UTC: PowerShell 7 parses startsAt as a UTC DateTime, $start is local
        $fired = Get-InjectionAlerts | Where-Object { $preexisting -or ([datetime]$_.startsAt).ToUniversalTime() -ge $start.ToUniversalTime().AddSeconds(-30) }
        Write-Host ("`r   waiting... {0:N0} s" -f ((Get-Date) - $start).TotalSeconds) -NoNewline
    }
    Write-Host ""
    if ($fired) {
        foreach ($a in $fired) { Good ("ALERT {0} [{1}] event={2}: {3}" -f $a.labels.alertname, $a.labels.severity, $a.labels.event, $a.annotations.summary) }
        Good ("attack -> alert in {0:N0} s. Runbook: {1}" -f ((Get-Date) - $start).TotalSeconds, $fired[0].annotations.runbook)
        Show-Url "$AlertManager/#/alerts" 8
        Show-Url "$Grafana/d/helpdesk-security?from=now-15m&to=now&refresh=10s" 10
    } else { Bad "no alert within 4 min: show the Grafana spike and the drill slide (docs/evidence/09)" }

    Say "Response plan: detect -> contain -> eradicate -> recover -> learn (docs/INCIDENT-RESPONSE.md)."
    if (Confirm-Yes "Run the containment too (rotate SECRET_KEY: the attacker's cookie stops working, ~1 min)?") {
        & .\scripts\incident-drill.ps1 -Base $Base -Prom $Prom -AlertManager $AlertManager -Out reports\demo-incident.txt
    }
}

# ---------------------------------------------------------------------------
function Invoke-Cleanup {
    Title "Cleanup: live demo branches"
    $local = git branch --list "demo/live-secret-*" | ForEach-Object { $_.Trim(" *") }
    $remote = git ls-remote --heads origin "demo/live-secret-*" | ForEach-Object { ($_ -split "refs/heads/")[1] }
    if (-not ($local + $remote)) { Good "nothing to clean"; return }
    Say "local : $($local -join ', ')"; Say "remote: $($remote -join ', ')"
    if (Confirm-Yes "Delete these branches (the fake key never served anywhere)?") {
        foreach ($b in $remote) { git push origin --delete $b }
        foreach ($b in $local) { git branch -D $b }
        Good "deleted"
    }
}

if ($Pace -gt 0) {
    # recording: larger terminal text (Windows Terminal zoom, Ctrl + =)
    Focus-Terminal; Start-Sleep 1
    1..2 | ForEach-Object {
        [Demo.Win]::keybd_event(0x11, 0, 0, [UIntPtr]::Zero); [Demo.Win]::keybd_event(0xBB, 0, 0, [UIntPtr]::Zero)
        [Demo.Win]::keybd_event(0xBB, 0, 2, [UIntPtr]::Zero); [Demo.Win]::keybd_event(0x11, 0, 2, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 300
    }
}

switch ($Part) {
    "check"     { Invoke-Check }
    "pipeline"  { Invoke-Pipeline }
    "hardened"  { Invoke-Hardened }
    "detection" { Invoke-Detection }
    "cleanup"   { Invoke-Cleanup }
    "all"       {
        Invoke-Pipeline; Invoke-Hardened; Invoke-Detection
        if ($script:pushedBranch) {
            Title "Back to part 1: the pipeline of $($script:pushedBranch)"
            Say "secrets:gitleaks failed, so build, image scan and DAST were skipped."
            Show-Url "$Repo/-/pipelines?ref=$([uri]::EscapeDataString($script:pushedBranch))" 12
        }
        Title "End of demo"
    }
}
