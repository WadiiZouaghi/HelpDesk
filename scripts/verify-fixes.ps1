# Regression checks: each original weakness (F1-F9) must now be blocked.
# Run against YOUR local instance only:  .\scripts\verify-fixes.ps1 [-Base http://localhost:5000]
param([string]$Base = "http://localhost:5000")
$ErrorActionPreference = "Stop"
$results = [System.Collections.Generic.List[object]]::new()

function Add-Check($id, $label, [bool]$ok, $detail) {
    $results.Add([pscustomobject]@{ Faille = $id; Contrôle = $label; Résultat = $(if ($ok) { "OK" } else { "ÉCHEC" }); Détail = $detail })
}
function Get-Csrf($session, $path) {
    $page = Invoke-WebRequest "$Base$path" -WebSession $session -UseBasicParsing
    return ([regex]'name="csrf_token" value="([^"]+)"').Match($page.Content).Groups[1].Value
}
function New-Login($user, $pass) {
    $s = New-Object Microsoft.PowerShell.Commands.WebRequestSession
    $token = Get-Csrf $s "/login"
    Invoke-WebRequest "$Base/login" -Method Post -WebSession $s -UseBasicParsing `
        -Body @{ username = $user; password = $pass; csrf_token = $token } | Out-Null
    return $s
}
function Get-Status($session, $url, $method = "Get", $body = $null) {
    try {
        $r = Invoke-WebRequest $url -Method $method -WebSession $session -Body $body -UseBasicParsing -MaximumRedirection 0
        return [int]$r.StatusCode
    } catch { return [int]$_.Exception.Response.StatusCode }
}

$alice = New-Login "alice" "alice123"

# F1 — SQL injection in the search box
$q = [uri]::EscapeDataString("') OR 1=1--")
$page = Invoke-WebRequest "$Base/tickets?q=$q" -WebSession $alice -UseBasicParsing
Add-Check "F1" "Recherche ') OR 1=1-- ne révèle pas les tickets de bob" ($page.Content -notmatch "Mot de passe expir") "HTTP $($page.StatusCode)"

# F2 — reflected XSS
$x = [uri]::EscapeDataString("<script>alert(1)</script>")
$page = Invoke-WebRequest "$Base/tickets?q=$x" -WebSession $alice -UseBasicParsing
Add-Check "F2" "Balise <script> renvoyée échappée" (($page.Content -notmatch "<script>alert") -and ($page.Content -match "&lt;script&gt;")) "échappée en &lt;script&gt;"

# F3 — IDOR on another user's ticket
$code = Get-Status $alice "$Base/tickets/3"
Add-Check "F3" "alice ne peut pas lire le ticket #3 de bob" ($code -eq 403) "HTTP $code"

# F4 — mass assignment of the role at sign-up
$name = "tmp_" + (Get-Random -Maximum 99999)
$anon = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$token = Get-Csrf $anon "/register"
Invoke-WebRequest "$Base/register" -Method Post -WebSession $anon -UseBasicParsing `
    -Body @{ username = $name; email = "$name@x.test"; password = "Passw0rd!"; role = "admin"; csrf_token = $token } | Out-Null
$mallory = New-Login $name "Passw0rd!"
$code = Get-Status $mallory "$Base/admin/users"
Add-Check "F4" "Inscription avec role=admin ne donne pas l'accès admin" ($code -eq 403) "HTTP $code sur /admin/users"

# F5 — no secret in the code
$hard = Select-String -Path "$PSScriptRoot\..\app\*.py" -Pattern 'SECRET_KEY\s*=\s*"' -Quiet
Add-Check "F5" "Aucune SECRET_KEY en dur dans le code" (-not $hard) "clé lue dans l'environnement"

# F7 — hardening headers, no debug page
$h = Invoke-WebRequest "$Base/login" -UseBasicParsing
$okHeaders = $h.Headers["Content-Security-Policy"] -and $h.Headers["X-Frame-Options"] -eq "DENY" -and $h.Headers["X-Content-Type-Options"] -eq "nosniff"
Add-Check "F7" "En-têtes CSP / X-Frame-Options / nosniff présents" ([bool]$okHeaders) "CSP: $([string]$h.Headers['Content-Security-Policy'] -replace ';.*','; …')"
$cookieFlags = [string]$h.Headers["Set-Cookie"]
Add-Check "F7" "Cookie de session HttpOnly + SameSite=Lax" (($cookieFlags -match "HttpOnly") -and ($cookieFlags -match "SameSite=Lax")) $cookieFlags.Split(";")[1..3] -join ";"

# F8 — open redirect after login
$s = New-Object Microsoft.PowerShell.Commands.WebRequestSession
$token = Get-Csrf $s "/login"
try {
    $r = Invoke-WebRequest "$Base/login?next=//evil.example" -Method Post -WebSession $s -UseBasicParsing -MaximumRedirection 0 `
        -Body @{ username = "alice"; password = "alice123"; csrf_token = $token }
    $loc = $r.Headers["Location"]
} catch { $loc = $_.Exception.Response.Headers.Location.OriginalString }
Add-Check "F8" "next=//evil.example ignoré après connexion" ($loc -notmatch "evil") "Location: $loc"

# F9 — CSRF
$code = Get-Status $alice "$Base/tickets/1/comments" "Post" @{ body = "sans jeton" }
Add-Check "F9" "POST sans jeton CSRF refusé" ($code -eq 400) "HTTP $code"

$results | Format-Table -AutoSize -Wrap
if ($results.Résultat -contains "ÉCHEC") { exit 1 }
