# Generates a local .env with fresh random secrets (F5: secrets never in git).
# Usage:  .\scripts\new-env.ps1   (from the project root)
$ErrorActionPreference = "Stop"
function New-Secret([int]$bytes = 32) {
    $buf = [byte[]]::new($bytes)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($buf)
    return [Convert]::ToHexString($buf).ToLower()
}
$envFile = Join-Path $PSScriptRoot "..\.env"
@"
POSTGRES_DB=helpdesk
POSTGRES_USER=helpdesk
POSTGRES_PASSWORD=$(New-Secret 18)
SECRET_KEY=$(New-Secret 32)
"@ | Set-Content -Path $envFile -NoNewline:$false
Write-Host "Wrote $envFile with new random secrets."
