param(
    [string]$Version = "3.0.0-beta.1",
    [switch]$SkipPublish,
    [switch]$SkipPayload
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root "src"
$tmp = Join-Path $root ".tmp"
$payloadDir = Join-Path $tmp "payload"
$zip = Join-Path $tmp "payload.zip"
$outDir = Join-Path $root ("release\v" + $Version)
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"

New-Item -ItemType Directory -Force -Path $tmp, $outDir | Out-Null

if (-not $SkipPublish) {
    Write-Host "[1/4] publish App / Agent / Host ..."
    $env:DOTNET_CLI_HOME = Join-Path $root ".dotnet"
    $env:NUGET_PACKAGES = Join-Path $root ".nuget"
    $env:TMP = Join-Path $root ".tmp"
    $env:TEMP = Join-Path $root ".tmp"
    Remove-Item -Recurse -Force $payloadDir -ErrorAction SilentlyContinue
    $projects = @(
        @{ Name = "App";   Path = "JiYuKiller.App\JiYuKiller.App.csproj" },
        @{ Name = "Agent"; Path = "JiYuKiller.Agent\JiYuKiller.Agent.csproj" },
        @{ Name = "Host";  Path = "JiYuKiller.Host\JiYuKiller.Host.csproj" }
    )
    foreach ($p in $projects) {
        $dst = Join-Path $payloadDir $p.Name
        & dotnet publish (Join-Path $src $p.Path) -c Release -o $dst -v q | Out-Null
        if ($LASTEXITCODE -ne 0) { throw ("publish failed: " + $p.Name) }
        Write-Host ("      ok " + $p.Name)
    }
    # 去掉调试符号，减小安装包体积
    Get-ChildItem -Path $payloadDir -Recurse -Include *.pdb | Remove-Item -Force -ErrorAction SilentlyContinue
}

if (-not $SkipPayload) {
    Write-Host "[2/4] build payload.zip ..."
    Remove-Item -Force $zip -ErrorAction SilentlyContinue
    Compress-Archive -Path (Join-Path $payloadDir "*") -DestinationPath $zip -CompressionLevel Optimal -Force
    $sz = (Get-Item $zip).Length
    Write-Host ("      payload.zip = {0:N0} bytes" -f $sz)
}

Write-Host "[3/4] compile single-file bootstrappers with csc ..."
$srcs = Get-ChildItem (Join-Path $src "JiYuKiller.Boot\*.cs") | ForEach-Object { $_.FullName }
if ($srcs.Count -eq 0) { throw "no boot sources found" }

$refs = @(
    "/r:System.Core.dll",
    "/r:System.Drawing.dll",
    "/r:System.Windows.Forms.dll",
    "/r:System.IO.Compression.dll",
    "/r:System.IO.Compression.FileSystem.dll",
    "/r:System.Security.dll"
)

$variants = @(
    @{ Tag = "portable-x64"; Plat = "x64"; Def = "" },
    @{ Tag = "portable-x86"; Plat = "x86"; Def = "" },
    @{ Tag = "setup-x64";    Plat = "x64"; Def = "/define:SETUP" },
    @{ Tag = "setup-x86";    Plat = "x86"; Def = "/define:SETUP" }
)

$made = @()
foreach ($v in $variants) {
    $tag = $v.Tag
    $plat = $v.Plat
    $exeOut = Join-Path $outDir ("JiYuKiller-" + $Version + "-" + $tag + ".exe")
    $platArg = "/platform:" + $plat
    $outArg = "/out:" + $exeOut
    $resArg = "/resource:" + $zip + ",payload.zip"
    $icoArg = "/win32icon:" + (Join-Path $root "assets\app.ico")
    $argv = @("/nologo", "/target:winexe", "/optimize+", $platArg, $outArg, $resArg, $icoArg) + $refs
    if ($v.Def -ne "") { $argv += $v.Def }
    $argv += $srcs
    & $csc @argv
    if ($LASTEXITCODE -ne 0) { throw ("csc failed: " + $tag + " (exit " + $LASTEXITCODE + ")") }
    $made += (Get-Item $exeOut)
    Write-Host ("      ok {0,-14} {1,10:N0} bytes" -f $tag, (Get-Item $exeOut).Length)
}

Write-Host "[4/4] checksums + docs ..."
foreach ($f in @("RELEASE-NOTES-v3.0.0-beta.md", "..\README.md", "..\LICENSE")) {
    $p = Join-Path $root ("release\" + $f)
    if (Test-Path $p) { Copy-Item $p $outDir -Force }
}

$lines = @()
foreach ($f in $made) {
    $h = (Get-FileHash $f -Algorithm SHA256).Hash.ToLower()
    $lines += ($h + "  " + $f.Name)
}
$lines | Set-Content -Path (Join-Path $outDir "SHA256SUMS.txt") -Encoding ASCII
Write-Host ""
Write-Host "release dir: $outDir"
Get-ChildItem $outDir -File | Select-Object Name, Length | Format-Table -AutoSize | Out-String | Write-Host
