# Package the Windows release: release\JiYuKiller-<version>-win-x64.zip
# Usage: powershell -ExecutionPolicy Bypass -File tools\package-release.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$props = Join-Path $root 'src\Directory.Build.props'
$ver = ([xml](Get-Content $props -Raw)).Project.PropertyGroup.Version
if (-not $ver) { $ver = '0.0.0' }

$tmp = Join-Path $root '.tmp\pack'
if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

foreach ($p in @('JiYuKiller.App', 'JiYuKiller.Agent', 'JiYuKiller.Host')) {
    $src = Join-Path $root "release\$p"
    if (-not (Test-Path $src)) { Write-Warning "missing $src - run publish task first"; continue }
    Copy-Item -LiteralPath $src -Destination (Join-Path $tmp $p) -Recurse -Force
}

Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination $tmp -Force
# v3.7.1: main archive includes the separately versioned S-mode source package.
Copy-Item -LiteralPath (Join-Path $root 'tools\s-mode') -Destination (Join-Path $tmp 'S模式') -Recurse -Force
if (Test-Path (Join-Path $root 'LICENSE')) {
    Copy-Item -LiteralPath (Join-Path $root 'LICENSE') -Destination $tmp -Force
}
# v3.5.1: the green archive also ships the complete illustrated manual,
# reports, evidence screenshots/logs and release notes.
$docsSrc = (Resolve-Path (Join-Path $root 'docs')).Path
$docsDst = Join-Path $tmp 'docs'
Copy-Item -LiteralPath $docsSrc -Destination $docsDst -Recurse -Force
if (-not (Test-Path (Join-Path $docsDst 'img\v3.5.1-sealed-cmd.png'))) {
    throw 'docs staging failed: evidence image missing'
}
$notes = Join-Path $root "release\RELEASE-NOTES-v$ver.md"
if (Test-Path $notes) { Copy-Item -LiteralPath $notes -Destination $tmp -Force }
$portable = Join-Path $root "release\v$ver\JiYuKiller-$ver-portable-x64.exe"
if (-not (Test-Path $portable)) { throw "portable x64 package missing: $portable" }
Copy-Item -LiteralPath $portable -Destination $tmp -Force

$zip = Join-Path $root "release\JiYuKiller-$ver-win-x64.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $tmp '*') -DestinationPath $zip -CompressionLevel Optimal
$size = [math]::Round((Get-Item $zip).Length / 1MB, 2)
Write-Host "[OK] packaged: $zip ($size MB)"

# Standalone S-mode archive, versioned exactly like the desktop app.
$sZip = Join-Path $root ("release\JiYuKiller-S-Mode-$ver.zip")
if (Test-Path $sZip) { Remove-Item $sZip -Force }
Compress-Archive -Path (Join-Path $root 'tools\s-mode\*') -DestinationPath $sZip -CompressionLevel Optimal
Copy-Item -LiteralPath $sZip -Destination (Join-Path $root "release\v$ver") -Force
$sHash = (Get-FileHash $sZip -Algorithm SHA256).Hash.ToLower()
("$sHash  " + [IO.Path]::GetFileName($sZip)) | Set-Content -Path ($sZip + '.sha256') -Encoding ASCII
Write-Host ("[OK] S-mode: {0} ({1:N0} bytes) SHA256 {2}" -f $sZip, (Get-Item $sZip).Length, $sHash)
