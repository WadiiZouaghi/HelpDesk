# Builds the local hardened deployment end to end (§4.5, §4.7):
#   kind cluster -> Calico (enforces NetworkPolicy) -> Kyverno + policies
#   -> Prometheus/Grafana/Alertmanager -> app image -> secrets -> workloads.
# Usage (project root):  .\scripts\deploy-kind.ps1        (idempotent)
#                         .\scripts\deploy-kind.ps1 -Recreate
param([switch]$Recreate)
$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true   # a failing kubectl/helm stops the script
Set-Location (Split-Path $PSScriptRoot -Parent)

$Cluster = "devsecops"
$Image = "helpdesk:1.0.0"
$CalicoVersion = "v3.29.3"

function Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }
function New-Secret([int]$bytes = 32) {
    $buf = [byte[]]::new($bytes)
    [System.Security.Cryptography.RandomNumberGenerator]::Fill($buf)
    [Convert]::ToHexString($buf).ToLower()
}
function Test-K8sObject($kind, $name, $ns) {
    kubectl get $kind $name -n $ns --ignore-not-found -o name 2>$null
}
function Invoke-Retry([scriptblock]$Action, [int]$Attempts = 20, [int]$DelaySeconds = 10) {
    for ($i = 1; $i -le $Attempts; $i++) {
        try { & $Action; return } catch {
            if ($i -eq $Attempts) { throw }
            Write-Host "   (not ready yet, retry $i/$Attempts in ${DelaySeconds}s)"
            Start-Sleep $DelaySeconds
        }
    }
}
function Install-Chart($release, $ns, [string[]]$chartArgs) {
    # A release left "pending" by an interrupted run cannot be upgraded: reinstall it.
    $status = try { (helm status $release -n $ns -o json 2>$null | ConvertFrom-Json).info.status } catch { $null }
    if ($status -and $status -like "pending*") { helm uninstall $release -n $ns --wait | Out-Null }
    helm upgrade --install $release @chartArgs -n $ns --create-namespace --wait --timeout 20m | Out-Null
}

if ($Recreate) { Step "Deleting cluster $Cluster"; kind delete cluster --name $Cluster }
if (-not ((kind get clusters 2>$null) -contains $Cluster)) {
    Step "Creating kind cluster (default CNI disabled)"
    kind create cluster --config k8s/kind-config.yaml
}
kubectl config use-context "kind-$Cluster" | Out-Null

Step "Installing Calico $CalicoVersion (NetworkPolicy enforcement)"
kubectl apply -f "https://raw.githubusercontent.com/projectcalico/calico/$CalicoVersion/manifests/calico.yaml" | Out-Null
kubectl -n kube-system rollout status daemonset/calico-node --timeout=600s
kubectl wait --for=condition=Ready nodes --all --timeout=300s

Step "Installing Kyverno (admission control)"
helm repo add kyverno https://kyverno.github.io/kyverno/ --force-update | Out-Null
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts --force-update | Out-Null
helm repo update | Out-Null
Install-Chart kyverno kyverno @("kyverno/kyverno")
kubectl -n kyverno rollout status deployment/kyverno-admission-controller --timeout=300s
# The admission webhook can refuse calls for a few seconds after the rollout.
Invoke-Retry { kubectl apply -f k8s/kyverno/policies.yaml }
kubectl wait --for=jsonpath='{.status.conditionStatus.ready}'=true validatingpolicy/helpdesk-pod-hardening --timeout=180s

Step "Installing Prometheus / Alertmanager / Grafana"
kubectl create namespace monitoring --dry-run=client -o yaml | kubectl apply -f - | Out-Null
if (-not (Test-K8sObject secret grafana-admin monitoring)) {
    kubectl -n monitoring create secret generic grafana-admin `
        --from-literal=admin-user=admin "--from-literal=admin-password=$(New-Secret 12)" | Out-Null
}
Install-Chart kps monitoring @("prometheus-community/kube-prometheus-stack", "-f", "monitoring/kps-values.yaml")
kubectl apply -f monitoring/helpdesk-monitoring.yaml -f monitoring/grafana-dashboard.yaml   # (kps-values.yaml is Helm values, not a manifest)

Step "Building and loading the application image $Image"
docker build -t $Image . | Out-Null
# Only the locally built image is side-loaded; the node pulls postgres:16 itself
# (Docker Desktop's multi-platform image store breaks `kind load` for it).
kind load docker-image $Image --name $Cluster

Step "Namespace, RBAC and runtime secrets (never written to git)"
kubectl apply -f k8s/00-namespace.yaml -f k8s/10-rbac.yaml
if (-not (Test-K8sObject secret helpdesk-db helpdesk)) {
    $dbPassword = New-Secret 18
    kubectl -n helpdesk create secret generic helpdesk-db "--from-literal=POSTGRES_PASSWORD=$dbPassword" | Out-Null
    kubectl -n helpdesk create secret generic helpdesk-app `
        "--from-literal=SECRET_KEY=$(New-Secret 32)" `
        "--from-literal=DATABASE_URL=postgresql://helpdesk:$dbPassword@db:5432/helpdesk" | Out-Null
}

Step "Workloads and network segmentation"
kubectl apply -f k8s/20-postgres.yaml -f k8s/30-app.yaml -f k8s/40-networkpolicies.yaml
kubectl -n helpdesk rollout status statefulset/helpdesk-db --timeout=300s
kubectl -n helpdesk rollout status deployment/helpdesk-app --timeout=300s

Step "Done"
Write-Host "HelpDesk      http://localhost:8088"
Write-Host "Grafana       http://localhost:3000  (admin / kubectl -n monitoring get secret grafana-admin -o jsonpath='{.data.admin-password}' | base64 -d)"
Write-Host "Prometheus    http://localhost:9090"
Write-Host "Alertmanager  http://localhost:9093"
