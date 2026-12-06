# 打包 Windows 发布包：release\JiYuKiller-<版本>-win-x64.zip
# 用法：powershell -ExecutionPolicy Bypass -File tools\package-release.ps1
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
    Copy-Item $src (Join-Path $tmp $p) -Recurse -Force
}

Copy-Item (Join-Path $root 'README.md') $tmp -Force
Copy-Item (Join-Path $root 'LICENSE') $tmp -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path (Join-Path $tmp 'docs') | Out-Null
Copy-Item (Join-Path $root 'docs\使用手册-图文版.md') (Join-Path $tmp 'docs') -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $root 'docs\VSCode调试.md') (Join-Path $tmp 'docs') -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $root 'docs\测试报告-v2.1.md') (Join-Path $tmp 'docs') -Force -ErrorAction SilentlyContinue
Copy-Item (Join-Path $root 'docs\使用声明与版权.md') (Join-Path $tmp 'docs') -Force -ErrorAction SilentlyContinue

$zip = Join-Path $root "release\JiYuKiller-$ver-win-x64.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $tmp '*') -DestinationPath $zip -CompressionLevel Optimal
$size = [math]::Round((Get-Item $zip).Length / 1MB, 2)
Write-Host "[OK] packaged: $zip ($size MB)"
