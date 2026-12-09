# Windows-compatible Phase 1 verification & Docker spike runner.
# Runs Go/Python suites natively on Windows and Linux kernel/CA spikes inside Docker Desktop.
param(
    [switch]$SkipDocker
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

Write-Host "[1/5] Running Go tests, vet, and OPA latency benchmark..."
go test -v ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
go test -bench=BenchmarkOPAEvaluationUnder1ms -benchmem ./proxy
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
go vet ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/5] Running Python contract/adapter tests and ruff..."
$env:PYTHONPATH = "$RepoRoot;$RepoRoot\contracts\python"
python -m pytest contracts/python/tests adapters/tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
ruff check contracts adapters
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($SkipDocker) {
    Write-Host "SkipDocker set; skipping Docker spikes."
    exit 0
}

Write-Host "[3/5] Running Spike 01 (netns + nftables + conntrack abort) via Docker Desktop..."
docker run --rm --privileged -v "${RepoRoot}\spikes:/spikes:ro" alpine:3.21 sh -c "apk add --no-cache bash iproute2 nftables conntrack-tools >/dev/null && tr -d '\r' < /spikes/01_netns_nftables_docker.sh > /tmp/s01.sh && bash /tmp/s01.sh"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[4/5] Building & smoke-testing hardened Httpx container (Windows Docker Desktop runc)..."
docker build -t orionweave/httpx:1.6.10 tools/httpx
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
docker run --rm --user 10001:10001 --cap-drop=ALL --security-opt=no-new-privileges:true --read-only --pids-limit=256 --memory=512m --cpus=1.0 --tmpfs /work:rw,noexec,nosuid,size=64m --network=none orionweave/httpx:1.6.10 -version
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[5/5] Running Spike 03 CA Name Constraints matrix via Docker Desktop..."
$CertDir = Join-Path $env:TEMP "ow-ca-matrix-$PID"
New-Item -ItemType Directory -Force $CertDir | Out-Null
try {
    go run spikes/export_test_certs.go $CertDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $MatrixScript = @'
#!/bin/sh
set -eu
apk add --no-cache openssl python3 nodejs >/dev/null
openssl verify -CAfile /certs/ca.pem -verify_hostname www.example.com /certs/in_scope_dns.pem
if openssl verify -CAfile /certs/ca.pem -verify_hostname evil.com /certs/out_of_scope_dns.pem 2>/dev/null; then
  echo "FAIL: out-of-scope DNS accepted"; exit 1
fi
openssl verify -CAfile /certs/ca.pem -verify_ip 10.10.1.5 /certs/in_scope_ip.pem
if openssl verify -CAfile /certs/ca.pem -verify_ip 192.168.1.5 /certs/out_of_scope_ip.pem 2>/dev/null; then
  echo "FAIL: out-of-scope IP accepted"; exit 1
fi
python3 -c "import ssl; ssl.create_default_context(cafile='/certs/ca.pem'); print('PASS: Python SSL', ssl.OPENSSL_VERSION)"
node -e "const c=require('crypto'),fs=require('fs'); console.log('PASS: Node X509', new c.X509Certificate(fs.readFileSync('/certs/in_scope_dns.pem')).subject)"
'@
    [System.IO.File]::WriteAllText((Join-Path $CertDir "run_matrix.sh"), ($MatrixScript -replace "`r`n", "`n"))
    docker run --rm -v "${CertDir}:/certs:ro" alpine:3.21 sh /certs/run_matrix.sh
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Remove-Item -Recurse -Force $CertDir -ErrorAction SilentlyContinue
}

Write-Host "PASS: All Windows-compatible Phase 1 checks and Docker spikes passed."
