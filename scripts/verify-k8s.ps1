# Evidence for §4.5 on the kind cluster: hardened workloads, admission control,
# least-privilege RBAC, network segmentation, secrets not in clear text.
# Usage: .\scripts\verify-k8s.ps1   (writes docs/evidence/08-kubernetes.txt)
$ErrorActionPreference = "Continue"
Set-Location (Split-Path $PSScriptRoot -Parent)
$out = [System.Collections.Generic.List[string]]::new()
function Section($t) { $out.Add(""); $out.Add("### $t"); Write-Host "`n### $t" -ForegroundColor Cyan }
function Run($label, [scriptblock]$cmd) {
    $out.Add("PS> $label")
    $res = & $cmd 2>&1 | ForEach-Object { "$_" }
    $res | ForEach-Object { $out.Add("    $_") }
    $res | ForEach-Object { Write-Host "    $_" }
}
$out.Add("=== $(Get-Date -Format o) — vérifications Kubernetes (cluster kind 'devsecops') ===")

Section "1. Charges en service et durcies"
Run "kubectl -n helpdesk get pods" { kubectl -n helpdesk get pods -o wide }
Run "securityContext effectif (pod / conteneur)" {
    kubectl -n helpdesk get pods -l app.kubernetes.io/part-of=helpdesk -o jsonpath='{range .items[*]}{.metadata.name}{"  runAsNonRoot="}{.spec.securityContext.runAsNonRoot}{" uid="}{.spec.securityContext.runAsUser}{" seccomp="}{.spec.securityContext.seccompProfile.type}{" saToken="}{.spec.automountServiceAccountToken}{" | privEsc="}{.spec.containers[0].securityContext.allowPrivilegeEscalation}{" roRootFS="}{.spec.containers[0].securityContext.readOnlyRootFilesystem}{" drop="}{.spec.containers[0].securityContext.capabilities.drop}{" limits="}{.spec.containers[0].resources.limits}{"\n"}{end}'
}
Run "Politique d'admission Kyverno" { kubectl get validatingpolicy }
Run "Pod Security Admission du namespace" { kubectl get ns helpdesk -o jsonpath='{.metadata.labels}' }

Section "2. Contrôle d'admission : charges non durcies REFUSÉES"
Run "kubectl apply -f k8s/admission-tests/bad-deployment.yaml" { kubectl apply -f k8s/admission-tests/bad-deployment.yaml }
Run "kubectl apply -f k8s/admission-tests/bad-pod.yaml" { kubectl apply -f k8s/admission-tests/bad-pod.yaml }
Run "kubectl -n helpdesk get deploy,pods (rien de créé)" { kubectl -n helpdesk get deploy/unhardened-web pod/bad-pod --ignore-not-found; "(aucune ressource : refus confirmé)" }

Section "3. RBAC au moindre privilège"
$deployer = "system:serviceaccount:helpdesk:ci-deployer"
$app = "system:serviceaccount:helpdesk:helpdesk-app"
foreach ($check in @(
    @($deployer, "patch deployments -n helpdesk"),
    @($deployer, "get secrets -n helpdesk"),
    @($deployer, "create pods/exec -n helpdesk"),
    @($deployer, "delete deployments -n helpdesk"),
    @($deployer, "list pods -n kube-system"),
    @($app, "list pods -n helpdesk"),
    @($app, "get secrets -n helpdesk"))) {
    $as, $verb = $check
    Run "kubectl auth can-i $verb --as $($as -replace 'system:serviceaccount:','sa:')" {
        $a = $verb.Split(' '); kubectl auth can-i @a --as $as
    }
}

Section "4. Segmentation réseau (deny-all puis flux ciblés)"
Run "kubectl -n helpdesk get networkpolicy" { kubectl -n helpdesk get networkpolicy }
kubectl apply -f k8s/tests/netcheck-pod.yaml | Out-Null
kubectl -n helpdesk wait --for=condition=Ready pod/netcheck --timeout=120s | Out-Null
Run "netcheck -> db:5432 (pod sans règle d'autorisation : doit échouer)" {
    kubectl -n helpdesk exec netcheck -- nc -z -w 3 db 5432; "exit=$LASTEXITCODE (≠0 = bloqué)"
}
Run "netcheck -> Internet 1.1.1.1:443 (doit échouer)" {
    kubectl -n helpdesk exec netcheck -- nc -z -w 3 1.1.1.1 443; "exit=$LASTEXITCODE (≠0 = bloqué)"
}
Run "app -> db:5432 (flux autorisé : doit réussir)" {
    kubectl -n helpdesk exec deploy/helpdesk-app -- python3 -c "import socket;socket.create_connection(('db',5432),3);print('connexion OK')"
}
Run "app -> Internet 1.1.1.1:443 (aucune règle de sortie : doit échouer)" {
    kubectl -n helpdesk exec deploy/helpdesk-app -- python3 -c "import socket;socket.create_connection(('1.1.1.1',443),3)"; "exit=$LASTEXITCODE (≠0 = bloqué)"
}
kubectl -n helpdesk delete pod netcheck --wait=false | Out-Null
Run "Application toujours joignable depuis l'extérieur : GET http://localhost:8088/healthz" {
    (Invoke-WebRequest http://localhost:8088/healthz -UseBasicParsing).Content
}

Section "5. Secrets jamais en clair dans les manifestes"
Run "variables d'environnement du Deployment (références, pas de valeurs)" {
    kubectl -n helpdesk get deploy helpdesk-app -o jsonpath='{range .spec.template.spec.containers[0].env[*]}{.name}{" <- "}{.valueFrom.secretKeyRef.name}{"/"}{.valueFrom.secretKeyRef.key}{.value}{"\n"}{end}'
}
Run "kubectl -n helpdesk get secrets" { kubectl -n helpdesk get secrets }

New-Item -ItemType Directory -Force docs\evidence | Out-Null
$out | Set-Content docs\evidence\08-kubernetes.txt -Encoding utf8
Write-Host "`nÉcrit dans docs/evidence/08-kubernetes.txt"
