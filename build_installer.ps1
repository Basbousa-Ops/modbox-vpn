$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$Manifest = Get-Content -Raw -Path (Join-Path $Root 'features.json') | ConvertFrom-Json
$AppVersion = $Manifest.version
if (-not $AppVersion) { $AppVersion = '1.1.0' }

Write-Host "[1/4] Running pytest verification (v$AppVersion)..." -ForegroundColor Cyan
& .\.venv\Scripts\python.exe -m pytest -q
if ($LASTEXITCODE -ne 0) { throw 'pytest failed' }

Write-Host '[2/4] Building ModBoxVPN.exe with PyInstaller...' -ForegroundColor Cyan
if (Test-Path dist\ModBoxVPN) { Remove-Item -Recurse -Force dist\ModBoxVPN }
if (Test-Path build\modbox) { Remove-Item -Recurse -Force build\modbox }
& .\.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean installer\modbox.spec
if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed' }

Write-Host "[3/4] Packaging in-app update ZIP bundle (ModBoxVPN-win64-$AppVersion.zip)..." -ForegroundColor Cyan
$BundleDir = Join-Path $Root 'build\inapp_bundle'
if (Test-Path $BundleDir) { Remove-Item -Recurse -Force $BundleDir }
New-Item -ItemType Directory -Path $BundleDir -Force | Out-Null
Copy-Item -Path (Join-Path $Root 'dist\ModBoxVPN\*') -Destination $BundleDir -Recurse -Force
Copy-Item -Path (Join-Path $Root 'ui') -Destination (Join-Path $BundleDir 'ui') -Recurse -Force
Copy-Item -Path (Join-Path $Root 'assets') -Destination (Join-Path $BundleDir 'assets') -Recurse -Force
Copy-Item -Path (Join-Path $Root 'bin') -Destination (Join-Path $BundleDir 'bin') -Recurse -Force
Copy-Item -Path (Join-Path $Root 'features.json') -Destination (Join-Path $BundleDir 'features.json') -Force
if (Test-Path (Join-Path $Root 'data\rule_sets')) {
    New-Item -ItemType Directory -Path (Join-Path $BundleDir 'rule_sets') -Force | Out-Null
    Copy-Item -Path (Join-Path $Root 'data\rule_sets\*.srs') -Destination (Join-Path $BundleDir 'rule_sets') -Force -ErrorAction SilentlyContinue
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
