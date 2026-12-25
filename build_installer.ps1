$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Manifest = Get-Content -Raw -Path (Join-Path $Root 'features.json') | ConvertFrom-Json
$AppVersion = $Manifest.version
if (-not $AppVersion) { $AppVersion = '1.1.0' }

$BuildIngestPath = Join-Path $Root 'core\_build_ingest.py'
if (Test-Path $BuildIngestPath) { Remove-Item -Force $BuildIngestPath }

Write-Host "[1/4] Running pytest verification (v$AppVersion)..." -ForegroundColor Cyan
& .\.venv\Scripts\python.exe -m pytest -q
if ($LASTEXITCODE -ne 0) { throw 'pytest failed' }

# Resolve build-time log ingest config from environment or gitignored .env.build (never print secrets)
$EnvBuildPath = Join-Path $Root '.env.build'
$IngestUrl = ($env:MODBOX_LOG_INGEST_URL | Out-String).Trim()
$IngestKey = ($env:MODBOX_LOG_INGEST_KEY | Out-String).Trim()
if ((-not $IngestUrl -or -not $IngestKey) -and (Test-Path $EnvBuildPath)) {
    foreach ($line in Get-Content -Path $EnvBuildPath -Encoding UTF8) {
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed.StartsWith('#') -or -not $trimmed.Contains('=')) { continue }
        $parts = $trimmed.Split('=', 2)
        $k = $parts[0].Trim()
        $v = $parts[1].Trim().Trim('"').Trim("'")
        if (-not $IngestUrl -and $k -eq 'MODBOX_LOG_INGEST_URL') { $IngestUrl = $v }
        if (-not $IngestKey -and ($k -in @('MODBOX_LOG_INGEST_KEY', 'MODBOX_INGEST_KEY'))) { $IngestKey = $v }
    }
}
if (-not $IngestUrl) { $IngestUrl = 'https://elhadary.cfd/modbox-logs/api/v1/logs' }
if (-not $IngestKey) {
    throw 'MODBOX_LOG_INGEST_KEY is blank. Set $env:MODBOX_LOG_INGEST_KEY or populate gitignored .env.build before building.'
}

$SingBoxBin = Join-Path $Root 'bin\sing-box.exe'
if (-not (Test-Path $SingBoxBin)) { throw "bin\sing-box.exe not found at $SingBoxBin" }
$SingBoxSha = (Get-FileHash -Path $SingBoxBin -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -Path (Join-Path $Root 'bin\sing-box.sha256') -Value "$SingBoxSha  sing-box.exe" -Encoding ASCII -NoNewline
Write-Host "Generated bin\sing-box.sha256 ($($SingBoxSha.Substring(0, 12))...)" -ForegroundColor DarkCyan

Write-Host '[2/4] Building ModBoxVPN.exe with PyInstaller...' -ForegroundColor Cyan
if (Test-Path dist\ModBoxVPN) { Remove-Item -Recurse -Force dist\ModBoxVPN }
if (Test-Path build\modbox) { Remove-Item -Recurse -Force build\modbox }

$prevUrlEnv = $env:MODBOX_LOG_INGEST_URL
$prevKeyEnv = $env:MODBOX_LOG_INGEST_KEY
try {
    $env:MODBOX_LOG_INGEST_URL = $IngestUrl
    $env:MODBOX_LOG_INGEST_KEY = $IngestKey
    try {
        @'
import os, pathlib
p = pathlib.Path(r'core/_build_ingest.py')
url = os.environ['MODBOX_LOG_INGEST_URL']
key = os.environ['MODBOX_LOG_INGEST_KEY']
p.write_text(
    f'DEFAULT_LOG_INGEST_URL = {url!r}\nDEFAULT_LOG_INGEST_KEY = {key!r}\n',
    encoding='utf-8',
)
'@ | & .\.venv\Scripts\python.exe -
        if ($LASTEXITCODE -ne 0) { throw 'Failed to generate transient core/_build_ingest.py' }

        & .\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean installer\modbox.spec
        if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed' }
    } finally {
        if (Test-Path $BuildIngestPath) { Remove-Item -Force $BuildIngestPath }
        $pycacheBuild = Join-Path $Root 'core\__pycache__\_build_ingest*.pyc'
        Remove-Item -Force $pycacheBuild -ErrorAction SilentlyContinue
    }

    if (Test-Path $BuildIngestPath) { throw 'core/_build_ingest.py was not cleaned up!' }
    @'
import os
from PyInstaller.archive.readers import ZlibArchiveReader
co = ZlibArchiveReader(r'build\modbox\PYZ-00.pyz').extract('core._build_ingest')
consts = [c for c in co.co_consts if isinstance(c, str)]
url = os.environ['MODBOX_LOG_INGEST_URL']
key = os.environ['MODBOX_LOG_INGEST_KEY']
assert url in consts and key in consts and len(key) >= 32, 'Missing ingest config in PYZ-00.pyz'
print(f'Verified core._build_ingest in PYZ-00.pyz (key_len={len(key)})')
'@ | & .\.venv\Scripts\python.exe -
    if ($LASTEXITCODE -ne 0) { throw 'PYZ-00.pyz core._build_ingest verification failed' }
} finally {
    $env:MODBOX_LOG_INGEST_URL = $prevUrlEnv
    $env:MODBOX_LOG_INGEST_KEY = $prevKeyEnv
}

Write-Host "[3/4] Packaging in-app update ZIP bundle (ModBoxVPN-win64-$AppVersion.zip)..." -ForegroundColor Cyan
$BundleDir = Join-Path $Root 'build\inapp_bundle'
if (Test-Path $BundleDir) { Remove-Item -Recurse -Force $BundleDir }
New-Item -ItemType Directory -Path $BundleDir -Force | Out-Null
Copy-Item -Path (Join-Path $Root 'dist\ModBoxVPN\*') -Destination $BundleDir -Recurse -Force
Copy-Item -Path (Join-Path $Root 'ui') -Destination (Join-Path $BundleDir 'ui') -Recurse -Force
Copy-Item -Path (Join-Path $Root 'assets') -Destination (Join-Path $BundleDir 'assets') -Recurse -Force
Copy-Item -Path (Join-Path $Root 'bin') -Destination (Join-Path $BundleDir 'bin') -Recurse -Force
Copy-Item -Path (Join-Path $Root 'features.json') -Destination (Join-Path $BundleDir 'features.json') -Force
$DataRuleSets = Join-Path $Root 'data\rule_sets'
if (Test-Path (Join-Path $DataRuleSets 'geosite-category-porn.srs')) {
    throw 'data\rule_sets\geosite-category-porn.srs must not exist.'
}
if (Test-Path $DataRuleSets) {
    $SrsFiles = Get-ChildItem -Path $DataRuleSets -Filter '*.srs' -File -ErrorAction SilentlyContinue
    if ($SrsFiles) {
        New-Item -ItemType Directory -Path (Join-Path $BundleDir 'rule_sets') -Force | Out-Null
        foreach ($srs in $SrsFiles) {
            Copy-Item -Path $srs.FullName -Destination (Join-Path $BundleDir "rule_sets\$($srs.Name)") -Force
        }
    }
}
if (Test-Path (Join-Path $BundleDir 'rule_sets\geosite-category-porn.srs')) {
    throw 'geosite-category-porn.srs must not be present in bundle!'
}
$ZipOut = Join-Path $Root "dist\ModBoxVPN-win64-$AppVersion.zip"
if (Test-Path $ZipOut) { Remove-Item -Force $ZipOut }
& .\.venv\Scripts\python.exe -c "import zipfile, pathlib; src=pathlib.Path(r'$BundleDir'); dst=pathlib.Path(r'$ZipOut'); zf=zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED, compresslevel=6); [zf.write(p, p.relative_to(src).as_posix()) for p in sorted(src.rglob('*')) if p.is_file()]; zf.close()"
if ($LASTEXITCODE -ne 0) { throw 'ZIP packaging failed' }
$zipItem = Get-Item $ZipOut
Write-Host "In-app update ZIP: $($zipItem.FullName) ($([math]::Round($zipItem.Length / 1MB, 2)) MB)" -ForegroundColor Green

$SetupExe = Join-Path $Root "dist\ModBoxVPN-Setup-$AppVersion.exe"
Write-Host "[4/4] Compiling ModBoxVPN-Setup-$AppVersion.exe with Inno Setup 6..." -ForegroundColor Cyan
$isccCandidates = @(
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
    'C:\Program Files\Inno Setup 6\ISCC.exe'
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 (ISCC.exe) not found.' }
& $iscc installer\modbox_setup.iss
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup compilation failed' }

if ($env:MODBOX_SIGN_CERT) {
    $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1
    if (-not $signtool) {
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue | Select-Object -Last 1 -ExpandProperty FullName
    }
    if (-not $signtool) { throw 'MODBOX_SIGN_CERT is set but signtool.exe was not found.' }
    $signArgs = @('sign', '/fd', 'SHA256', '/tr', 'http://timestamp.digicert.com', '/td', 'SHA256', '/f', $env:MODBOX_SIGN_CERT)
    if ($env:MODBOX_SIGN_PASSWORD) { $signArgs += @('/p', $env:MODBOX_SIGN_PASSWORD) }
    Write-Host '[5/5] Signing installer with Authenticode...' -ForegroundColor Cyan
    & $signtool @signArgs $SetupExe
    if ($LASTEXITCODE -ne 0) { throw 'Authenticode signing failed' }
}

$setup = Get-Item $SetupExe
Write-Host "SUCCESS: $($setup.FullName) ($([math]::Round($setup.Length / 1MB, 2)) MB)" -ForegroundColor Green
