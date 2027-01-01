param(
[string]$Version = "3.7.1",
    [switch]$SkipPublish,
    [switch]$SkipPayload,
    [switch]$SkipSelfContained
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root "src"
$tmp = Join-Path $root ".tmp"
$payloadDir = Join-Path $tmp "payload"
$zip = Join-Path $tmp "payload.zip"
$selfZips = @{}
$projects = @(
    @{ Name = "App";   Path = "JiYuKiller.App\JiYuKiller.App.csproj" },
    @{ Name = "Agent"; Path = "JiYuKiller.Agent\JiYuKiller.Agent.csproj" },
    @{ Name = "Host";  Path = "JiYuKiller.Host\JiYuKiller.Host.csproj" }
)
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

if (-not $SkipSelfContained) {
    Write-Host "[2b/4] publish self-contained single-file App / Agent / Host (x64 + x86) ..."
    $env:DOTNET_CLI_HOME = Join-Path $root ".dotnet"
    $env:NUGET_PACKAGES = Join-Path $root ".nuget"
    $env:TMP = Join-Path $root ".tmp"
    $env:TEMP = Join-Path $root ".tmp"
    $localSource = Join-Path $tmp "nuget-local"
    & python (Join-Path $PSScriptRoot "fetch-selfcontained-packs.py") $localSource
    if ($LASTEXITCODE -ne 0) { throw "self-contained runtime pack download failed" }
    foreach ($rid in @("win-x64", "win-x86")) {
        $selfPayload = Join-Path $tmp ("payload-full-" + $rid)
        Remove-Item -Recurse -Force $selfPayload -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force -Path $selfPayload | Out-Null
        foreach ($p in $projects) {
            $dst = Join-Path $selfPayload $p.Name
            $pubArgs = @("publish", (Join-Path $src $p.Path), "-c", "Release", "-r", $rid,
                "--self-contained", "true", "-p:PublishSingleFile=true",
                "-p:EnableCompressionInSingleFile=true", "-p:DebugType=None", "-p:DebugSymbols=false",
                ("-p:RestoreSources=" + $localSource), "-p:NuGetAudit=false", "-o", $dst, "-v", "q")
            & dotnet @pubArgs | Out-Null
            if ($LASTEXITCODE -ne 0) { throw ("self-contained publish failed: " + $p.Name + " " + $rid) }
            Write-Host ("      ok " + $rid + "/" + $p.Name)
        }
        $selfPayloadZip = Join-Path $tmp ("payload-full-" + $rid + ".zip")
        Remove-Item -Force $selfPayloadZip -ErrorAction SilentlyContinue
        Compress-Archive -Path (Join-Path $selfPayload "*") -DestinationPath $selfPayloadZip -CompressionLevel Optimal -Force
        $selfZips[$rid] = $selfPayloadZip
        Write-Host ("      payload-full-{0}.zip = {1:N0} bytes" -f $rid, (Get-Item $selfPayloadZip).Length)
    }
}

Write-Host "[3/4] compile single-file bootstrappers with csc ..."
# v3.4.1：Boot.cs 里的 Version 常量决定便携版释放目录 %LOCALAPPDATA%\JiYuKiller\app\<版本>。
# 旧脚本没替换它 → 3.4.0 的引导仍释放到 app\3.3.0，而那里已有旧版 .ready，于是直接启动了旧版 3.3.0 程序。
# 这里把 Boot 源码复制到临时目录并把常量强制替换为本次 $Version，保证每次打包版本与释放目录一致。
Write-Host ("      [stage0] root=[{0}] tmp=[{1}] zip=[{2}]" -f $root, $tmp, $zip)
$bootStage = Join-Path $tmp "bootsrc"
Write-Host ("      boot source staging: " + $bootStage)
if (Test-Path -LiteralPath $bootStage) { Remove-Item -LiteralPath $bootStage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $bootStage | Out-Null
Get-ChildItem (Join-Path $src "JiYuKiller.Boot\*.cs") | ForEach-Object {
    $txt = Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8
    $pattern = 'public const string Version = "[^"]+";'
    if ($_.Name -eq "Boot.cs" -and -not [regex]::IsMatch($txt, $pattern)) { throw "Boot.cs Version constant not found for patching" }
    $new = [regex]::Replace($txt, $pattern, ('public const string Version = "' + $Version + '";'))
    Set-Content -Path (Join-Path $bootStage $_.Name) -Value $new -Encoding UTF8
}
$srcs = Get-ChildItem (Join-Path $bootStage "*.cs") | ForEach-Object { $_.FullName }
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
    @{ Tag = "setup-x86";    Plat = "x86"; Def = "/define:SETUP" },
    @{ Tag = "full-x64";     Plat = "x64"; Def = "/define:SELFCONTENT /define:X64"; Zip = $selfZips["win-x64"] },
    @{ Tag = "full-x86";     Plat = "x86"; Def = "/define:SELFCONTENT /define:X86"; Zip = $selfZips["win-x86"] }
)

$made = @()
foreach ($v in $variants) {
    $tag = $v.Tag
    $plat = $v.Plat
    $exeOut = Join-Path $outDir ("JiYuKiller-" + $Version + "-" + $tag + ".exe")
    $platArg = "/platform:" + $plat
    $outArg = "/out:" + $exeOut
    $payloadZip = if ($v.ContainsKey("Zip")) { $v.Zip } else { $zip }
    if (-not $payloadZip -or -not (Test-Path -LiteralPath $payloadZip)) { throw ("missing payload for " + $tag) }
    $resArg = "/resource:" + $payloadZip + ",payload.zip"
    $icoArg = "/win32icon:" + (Join-Path $root "assets\app.ico")
    $argv = @("/nologo", "/target:winexe", "/optimize+", $platArg, $outArg, $resArg, $icoArg) + $refs
    if ($v.Def -ne "") { $argv += ($v.Def -split ' ') }
    $argv += $srcs
    & $csc @argv
    if ($LASTEXITCODE -ne 0) { throw ("csc failed: " + $tag + " (exit " + $LASTEXITCODE + ")") }
    $made += (Get-Item $exeOut)
    Write-Host ("      ok {0,-14} {1,10:N0} bytes" -f $tag, (Get-Item $exeOut).Length)
}

Write-Host "[4/4] checksums + docs ..."
$releaseDocs = @(("RELEASE-NOTES-v" + $Version + ".md"), "..\README.md", "..\LICENSE")
foreach ($relDoc in $releaseDocs) {
    $p = Join-Path $root ("release\" + $relDoc)
    if (Test-Path -LiteralPath $p) { Copy-Item -LiteralPath $p -Destination $outDir -Force }
    else { Write-Host ("      [warn] release doc not found: " + $p) }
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
