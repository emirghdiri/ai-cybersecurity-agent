# Lance SentinelPath en HTTPS sur https://sentinelpath.local (ce PC).
#
# Prerequis (une seule fois, voir README "Mise en ligne en HTTPS") :
#   1. mkcert -install                        (autorite de certification locale)
#   2. certificat dans ~/.sentinelpath/certs  (mkcert sentinelpath.local localhost 127.0.0.1)
#   3. ligne "127.0.0.1 sentinelpath.local" dans C:\Windows\System32\drivers\etc\hosts
#
# Usage, depuis la racine du projet :  .\scripts\start_https.ps1

$certs = Join-Path $HOME ".sentinelpath\certs"
$cert = Join-Path $certs "sentinelpath.pem"
$key = Join-Path $certs "sentinelpath-key.pem"
if (-not (Test-Path $cert) -or -not (Test-Path $key)) {
    Write-Error "Certificat introuvable dans $certs : generez-le avec mkcert (voir README)."
    exit 1
}

# L'agent IA interroge l'API en HTTPS et fait confiance a l'autorite locale mkcert.
$mkcert = (Get-Command mkcert -ErrorAction SilentlyContinue).Source
if (-not $mkcert) {  # installe par winget mais PATH pas encore recharge
    $mkcert = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Recurse `
        -Filter "mkcert*.exe" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $mkcert) { Write-Error "mkcert introuvable : winget install FiloSottile.mkcert"; exit 1 }
$caRoot = (& $mkcert -CAROOT).Trim()
$env:SENTINELPATH_API_URL = "https://localhost"
$env:SENTINELPATH_CA_BUNDLE = Join-Path $caRoot "rootCA.pem"

Write-Host "SentinelPath : https://sentinelpath.local  (Ctrl + C pour arreter)"
python -m uvicorn backend.main:app --host 127.0.0.1 --port 443 `
    --ssl-certfile $cert --ssl-keyfile $key
