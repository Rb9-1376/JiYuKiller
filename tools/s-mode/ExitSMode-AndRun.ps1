#Requires -Version 5.1
<#
.SYNOPSIS
    解除 Windows 10/11 的「S 模式」限制，并运行 JiYuKiller 机房工具箱。

.DESCRIPTION
    S 模式（Windows 10 S / Windows 10 Pro in S mode）通过代码完整性策略（CI / WDAC）
    只允许运行 Microsoft Store 分发的应用；任何第三方 exe（包括本工具）都会被拦截。
    官方出口是「设置 → 更新和安全 → 激活 → 转到 Microsoft Store → 退出 S 模式」，
    但机房机器常见 Store 打不开 / 无法更新，导致官方通道不可用。

    本脚本走系统策略层：
      1. 备份 SiPolicy.p7b、CiPolicies\Active\*.cip 与相关注册表项（可完整回滚）
      2. 取文件所有权 → 将 S 模式的 CI 策略文件改名（不删除，后缀 .jykbak）
      3. 将 HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy\SkuPolicyRequired 置 0
      4. 重启后策略不再强制，第三方程序即可运行
      5. 重启完成后再跑一次脚本（或加 -PostReboot），脚本会验证策略已解除，
         检查 .NET 10 Desktop Runtime，然后安装 / 启动 JiYuKiller

.PARAMETER DryRun
    只检测与体检，不修改任何文件/注册表。用于先看清机器当前状态。

.PARAMETER NoRestart
    改完策略后不自动重启，只提示手动重启（机房批量操作时建议用它，避免误重启）。

.PARAMETER PostReboot
    重启后验证阶段：确认 S 模式已解除 → 检查运行时 → 安装/启动软件。

.PARAMETER Rollback
    回滚：把 .jykbak 策略文件改回原名、恢复注册表项，然后提示重启。

.PARAMETER Simulate
    自测模式：所有系统路径与注册表读写都改用 -SimulateRoot 下的模拟文件，
    不会触碰真实系统。供 Test-ExitSMode.ps1 使用。

.PARAMETER SimulateRoot
    模拟根目录（配合 -Simulate）。

.PARAMETER AppPath
    指定要运行的 JiYuKiller 安装包或主程序。默认在同目录及常见下载目录里自动查找。

.PARAMETER SkipApp
    只解 S 模式，不启动软件。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\ExitSMode-AndRun.ps1 -DryRun

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\ExitSMode-AndRun.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\ExitSMode-AndRun.ps1 -PostReboot

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\ExitSMode-AndRun.ps1 -Rollback
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$NoRestart,
    [switch]$PostReboot,
    [switch]$Rollback,
    [switch]$Simulate,
    [string]$SimulateRoot,
    [string]$AppPath,
    [switch]$SkipApp
)

$ErrorActionPreference = 'Continue'
$script:ScriptVersion = '1.0.0'
$script:LogLines = New-Object System.Collections.ArrayList
$script:Failures = 0
$script:Warnings = 0

# ------------------------------------------------------------------ 输出 & 日志
function Write-Log {
    param([string]$Text, [string]$Level = 'INFO')
    $stamp = (Get-Date).ToString('HH:mm:ss')
    [void]$script:LogLines.Add("[$stamp][$Level] $Text")
    switch ($Level) {
        'OK'    { Write-Host ("[OK]   " + $Text) -ForegroundColor Green }
        'WARN'  { Write-Host ("[!]    " + $Text) -ForegroundColor Yellow; $script:Warnings++ }
        'ERR'   { Write-Host ("[X]    " + $Text) -ForegroundColor Red;    $script:Failures++ }
        'STEP'  { Write-Host ''; Write-Host ("=== " + $Text + " ===") -ForegroundColor Cyan }
        default { Write-Host ("[i]    " + $Text) -ForegroundColor Gray }
    }
}

function Get-LogDir {
    param($Ctx)
    $candidates = @()
    if ($Ctx -and $Ctx.Simulated -and $Ctx.ProgramData) {
        # 自测模式：日志落在模拟根目录下，不污染真实系统
        $candidates += (Join-Path $Ctx.ProgramData 'JiYuKiller\logs')
    }
    if ($Ctx -and $Ctx.ProgramData) {
        $candidates += (Join-Path $Ctx.ProgramData 'JiYuKiller\logs')
    }
    $candidates += @(
        (Join-Path $env:ProgramData 'JiYuKiller\logs'),
        (Join-Path $env:LOCALAPPDATA 'JiYuKiller\logs'),
        (Join-Path $env:TEMP 'JiYuKiller\logs')
    )
    foreach ($dir in $candidates) {
        if ([string]::IsNullOrWhiteSpace($dir)) { continue }
        try {
            if (-not (Test-Path -LiteralPath $dir)) {
                New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
            }
            $probe = Join-Path $dir '.write-test'
            Set-Content -LiteralPath $probe -Value 'ok' -Encoding ASCII -ErrorAction Stop
            Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
            return $dir
        } catch { }
    }
    return $null
}

function Save-Log {
    $dir = Get-LogDir -Ctx $script:Ctx
    if (-not $dir) { return }
    $file = Join-Path $dir ('exit-s-mode-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '.log')
    try {
        Add-Content -LiteralPath $file -Value $script:LogLines -Encoding UTF8 -ErrorAction Stop
        Write-Host ("[i]    日志已保存：" + $file) -ForegroundColor DarkGray
    } catch { }
}

# ------------------------------------------------------------------ 环境探测
function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        # S 模式 / 受限语言模式下回退探测
        $probe = 'HKLM:\SOFTWARE\JiYuKiller\admin-probe'
        try {
            New-Item -Path $probe -Force -ErrorAction Stop | Out-Null
            Remove-Item -Path $probe -Force -ErrorAction SilentlyContinue
            return $true
        } catch { return $false }
    }
}

function Get-Context {
    $ctx = [ordered]@{
        IsAdmin      = $false
        Root         = $env:SystemRoot
        CodeIntegrity = $null
        CiPolicies   = $null
        RegFile      = $null
        ProgramData  = $null
        Simulated    = [bool]$Simulate
        Build        = 0
        Caption      = ''
        PSVersion    = $PSVersionTable.PSVersion.ToString()
        LanguageMode = $ExecutionContext.SessionState.LanguageMode.ToString()
        SecureBoot   = 'Unknown'
    }

    if ($Simulate) {
        if ([string]::IsNullOrWhiteSpace($SimulateRoot)) {
            throw '使用 -Simulate 时必须同时给出 -SimulateRoot 目录'
        }
        $root = [System.IO.Path]::GetFullPath($SimulateRoot)
        if (-not (Test-Path -LiteralPath $root)) {
            New-Item -ItemType Directory -Path $root -Force | Out-Null
        }
        $ctx.Root = $root
        $ctx.CodeIntegrity = Join-Path $root 'System32\CodeIntegrity'
        $ctx.CiPolicies = Join-Path $ctx.CodeIntegrity 'CiPolicies\Active'
        $ctx.RegFile = Join-Path $root 'registry\SkuPolicyRequired.txt'
        $ctx.ProgramData = Join-Path $root 'ProgramData'
        $ctx.IsAdmin = $true
        $ctx.Build = 19045
        $ctx.Caption = 'Windows 10 Pro (simulated)'
        $ctx.SecureBoot = 'Off'
        return $ctx
    }

    $ctx.IsAdmin = Test-IsAdmin
    $ctx.CodeIntegrity = Join-Path $env:SystemRoot 'System32\CodeIntegrity'
    $ctx.CiPolicies = Join-Path $ctx.CodeIntegrity 'CiPolicies\Active'
    $ctx.ProgramData = $env:ProgramData

    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $ctx.Build = [int]$os.BuildNumber
        $ctx.Caption = $os.Caption
    } catch {
        try {
            $ctx.Build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
            $ctx.Caption = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').ProductName
        } catch { }
    }

    try {
        $sb = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop
        if ($null -ne $sb.SecurityServicesRunning) {
            $ctx.SecureBoot = if ($sb.SecurityServicesRunning -contains 1) { 'Running' } else { 'Off' }
        }
    } catch { }

    return $ctx
}

function Get-SModeState {
    param($Ctx)
    $state = [ordered]@{
        SkuPolicyRequired = $null
        SiPolicyPresent   = $false
        SiPolicyPath      = $null
        CiPolicyCount     = 0
        CaptionSaysS      = $false
        IsSMode           = 'Unknown'
        Reasons           = @()
    }

    $si = Join-Path $Ctx.CodeIntegrity 'SiPolicy.p7b'
    $state.SiPolicyPath = $si
    $state.SiPolicyPresent = Test-Path -LiteralPath $si

    if ($Ctx.Simulated) {
        if (Test-Path -LiteralPath $Ctx.RegFile) {
            $raw = (Get-Content -LiteralPath $Ctx.RegFile -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($null -ne $raw -and "$raw".Trim() -ne '') { $state.SkuPolicyRequired = [int]("$raw".Trim()) }
        }
    } else {
        try {
            $v = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name 'SkuPolicyRequired' -ErrorAction Stop
            $state.SkuPolicyRequired = [int]$v.SkuPolicyRequired
        } catch { $state.SkuPolicyRequired = $null }
    }

    if (Test-Path -LiteralPath $Ctx.CiPolicies) {
        $state.CiPolicyCount = @(Get-ChildItem -LiteralPath $Ctx.CiPolicies -Filter '*.cip' -File -ErrorAction SilentlyContinue).Count
    }

    if ($Ctx.Caption -match 'S\s*mode') { $state.CaptionSaysS = $true }

    if ($state.SkuPolicyRequired -eq 1) {
        $state.Reasons += 'SkuPolicyRequired=1（系统声明必须执行 S 模式策略）'
    }
    if ($state.SiPolicyPresent) {
        $state.Reasons += 'CodeIntegrity\SiPolicy.p7b 存在（S 模式强制策略文件在位）'
    }
    if ($state.CaptionSaysS) {
        $state.Reasons += '系统名称包含 "S mode"'
    }

    if ($state.SkuPolicyRequired -eq 1 -and $state.SiPolicyPresent) {
        $state.IsSMode = 'Yes'
    } elseif ($state.SkuPolicyRequired -eq 1 -or $state.SiPolicyPresent) {
        $state.IsSMode = 'Maybe'
    } elseif ($state.SkuPolicyRequired -eq 0 -and -not $state.SiPolicyPresent) {
        $state.IsSMode = 'No'
    }

    return $state
}

function Show-Report {
    param($Ctx, $State)
    Write-Host ''
    Write-Host '---------------- 环境体检 ----------------' -ForegroundColor Cyan
    Write-Host ("脚本版本        : " + $script:ScriptVersion)
    Write-Host ("PowerShell      : " + $Ctx.PSVersion + " / " + $Ctx.LanguageMode)
    Write-Host ("管理员权限      : " + $(if ($Ctx.IsAdmin) { '是' } else { '否（大多数操作会失败）' }))
    Write-Host ("系统            : " + $Ctx.Caption + "  (build " + $Ctx.Build + ")")
    Write-Host ("模拟模式        : " + $(if ($Ctx.Simulated) { '是 -> ' + $Ctx.Root } else { '否' }))
    Write-Host ("CodeIntegrity   : " + $Ctx.CodeIntegrity)
    Write-Host ("SkuPolicyRequired: " + $(if ($null -eq $State.SkuPolicyRequired) { '<不存在>' } else { $State.SkuPolicyRequired }))
    Write-Host ("SiPolicy.p7b    : " + $(if ($State.SiPolicyPresent) { '存在' } else { '不存在' }))
    Write-Host ("Active *.cip    : " + $State.CiPolicyCount + " 个")
    Write-Host ("S 模式判定      : " + $State.IsSMode)
    if ($State.Reasons.Count -gt 0) {
        foreach ($r in $State.Reasons) { Write-Host ("  - 依据：" + $r) -ForegroundColor Yellow }
    }
    Write-Host '------------------------------------------' -ForegroundColor Cyan
    Write-Host ''
}

# ------------------------------------------------------------------ 备份
function New-Backup {
    param($Ctx, $State)

    if ($Ctx.Simulated) {
        $base = Join-Path $Ctx.ProgramData 'JiYuKiller\sbackup'
    } else {
        $base = Join-Path $Ctx.ProgramData 'JiYuKiller\sbackup'
    }
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $dir = Join-Path $base $stamp

    try {
        New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null
    } catch {
        Write-Log ("无法创建备份目录：" + $dir + " -> " + $_.Exception.Message) 'ERR'
        return $null
    }

    # 1. 策略文件
    if ($State.SiPolicyPresent) {
        try {
            Copy-Item -LiteralPath $State.SiPolicyPath -Destination (Join-Path $dir 'SiPolicy.p7b') -Force -ErrorAction Stop
            Write-Log ("已备份 SiPolicy.p7b -> " + $dir) 'OK'
        } catch {
            Write-Log ("备份 SiPolicy.p7b 失败：" + $_.Exception.Message) 'WARN'
        }
    }

    # 2. Active 策略清单
    $listFile = Join-Path $dir 'CiPolicies-Active.txt'
    try {
        if (Test-Path -LiteralPath $Ctx.CiPolicies) {
            Get-ChildItem -LiteralPath $Ctx.CiPolicies -File -ErrorAction SilentlyContinue |
                Select-Object Name, Length, LastWriteTime |
                Format-Table -AutoSize | Out-String | Set-Content -LiteralPath $listFile -Encoding UTF8
            Write-Log ("已记录 Active 策略清单 -> " + $listFile) 'OK'
        }
    } catch {
        Write-Log ("记录策略清单失败：" + $_.Exception.Message) 'WARN'
    }

    # 3. 注册表导出
    $regFile = Join-Path $dir 'CI-Policy.reg'
    if ($Ctx.Simulated) {
        try {
            $line = if ($null -eq $State.SkuPolicyRequired) { '<absent>' } else { [string]$State.SkuPolicyRequired }
            Set-Content -LiteralPath (Join-Path $dir 'SkuPolicyRequired.txt') -Value $line -Encoding ASCII
            Write-Log '已备份（模拟）SkuPolicyRequired' 'OK'
        } catch { Write-Log ("备份（模拟）注册表失败：" + $_.Exception.Message) 'WARN' }
    } else {
        try {
            $regExe = Join-Path $env:SystemRoot 'System32\reg.exe'
            if (-not (Test-Path -LiteralPath $regExe)) { $regExe = 'reg.exe' }
            & $regExe export 'HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy' $regFile /y 2>&1 | Out-Null
            if (Test-Path -LiteralPath $regFile) {
                Write-Log ("已导出注册表 -> " + $regFile) 'OK'
            } else {
                Write-Log '注册表导出未生成文件（可能缺少 reg.exe），将使用内置方式回滚' 'WARN'
            }
        } catch {
            Write-Log ("注册表导出失败：" + $_.Exception.Message) 'WARN'
        }
    }

    # 4. 元信息
    try {
        $meta = @(
            'JiYuKiller S-Mode backup',
            'Created  : ' + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'),
            'Computer : ' + $env:COMPUTERNAME,
            'Caption  : ' + $Ctx.Caption,
            'Build    : ' + $Ctx.Build,
            'SiPolicy : ' + $State.SiPolicyPath,
            'SkuPolicyRequired: ' + $State.SkuPolicyRequired,
            'ActiveCiPolicies : ' + $State.CiPolicyCount,
            'Script   : ' + $script:ScriptVersion
        )
        Set-Content -LiteralPath (Join-Path $dir 'README.txt') -Value $meta -Encoding UTF8
    } catch { }

    return $dir
}

# ------------------------------------------------------------------ 提权（文件）
function Grant-FullControl {
    param([string]$Path, $Ctx)
    if ($Ctx.Simulated) { return $true }
    if (-not (Test-Path -LiteralPath $Path)) { return $false }

    $takeown = Join-Path $env:SystemRoot 'System32\takeown.exe'
    $icacls = Join-Path $env:SystemRoot 'System32\icacls.exe'
    $user = "$env:USERDOMAIN\$env:USERNAME"

    try {
        if (Test-Path -LiteralPath $takeown) {
            & $takeown /f $Path /a 2>&1 | Out-Null
        }
        if (Test-Path -LiteralPath $icacls) {
            & $icacls $Path /grant "$($user):F" /c 2>&1 | Out-Null
            & $icacls $Path /grant "*S-1-5-32-544:F" /c 2>&1 | Out-Null
        } else {
            # 精简系统缺 icacls 时用 cmdlet 兜底
            $acl = Get-Acl -LiteralPath $Path
            $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($user, 'FullControl', 'Allow')
            $acl.SetAccessRule($rule)
            Set-Acl -LiteralPath $Path -AclObject $acl
        }
        return $true
    } catch {
        Write-Log ("提权失败(" + $Path + ")：" + $_.Exception.Message) 'WARN'
        return $false
    }
}

# ------------------------------------------------------------------ 解除 S 模式
function Disable-SModePolicy {
    param($Ctx, $State)

    $result = [ordered]@{
        PolicyRenamed = $false
        CiRenamed     = 0
        RegWritten    = $false
        NeedRestart   = $false
        Errors        = @()
    }

    if (-not $Ctx.IsAdmin -and -not $DryRun) {
        $result.Errors += '需要管理员权限'
        Write-Log '必须以管理员身份运行（右键 -> 以管理员身份运行）' 'ERR'
        return $result
    }
    if (-not $Ctx.IsAdmin -and $DryRun) {
        Write-Log '-DryRun：当前非管理员，只做预演，不做任何修改' 'WARN'
    }

    # 1. SiPolicy.p7b
    if ($State.SiPolicyPresent) {
        $si = $State.SiPolicyPath
        $target = $si + '.jykbak'
        if ($DryRun) {
            Write-Log ("[DryRun] 将重命名 " + $si + " -> " + $target) 'INFO'
        } else {
            [void](Grant-FullControl -Path $si -Ctx $Ctx)
            try {
                if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue }
                Rename-Item -LiteralPath $si -NewName ((Split-Path -Leaf $target)) -Force -ErrorAction Stop
                $result.PolicyRenamed = $true
                $result.NeedRestart = $true
                Write-Log ("已改名策略文件：" + $si + " -> " + (Split-Path -Leaf $target)) 'OK'
            } catch {
                $msg = $_.Exception.Message
                $result.Errors += ("重命名 SiPolicy.p7b 失败：" + $msg)
                Write-Log ("重命名 SiPolicy.p7b 失败：" + $msg) 'ERR'
                Write-Log '提示：该文件被 TrustedInstaller 保护时，请在管理员 PowerShell 里先执行 takeown /f ... /a' 'INFO'
            }
        }
    } else {
        Write-Log 'SiPolicy.p7b 不在位，跳过（可能已解除或由其它机制管理）' 'INFO'
    }

    # 2. CiPolicies\Active\*.cip
    if (Test-Path -LiteralPath $Ctx.CiPolicies) {
        $cips = @(Get-ChildItem -LiteralPath $Ctx.CiPolicies -Filter '*.cip' -File -ErrorAction SilentlyContinue)
        foreach ($cip in $cips) {
            $t = $cip.FullName + '.jykbak'
            if ($DryRun) {
                Write-Log ("[DryRun] 将重命名 " + $cip.Name) 'INFO'
                continue
            }
            [void](Grant-FullControl -Path $cip.FullName -Ctx $Ctx)
            try {
                if (Test-Path -LiteralPath $t) { Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue }
                Rename-Item -LiteralPath $cip.FullName -NewName ($cip.Name + '.jykbak') -Force -ErrorAction Stop
                $result.CiRenamed++
                $result.NeedRestart = $true
            } catch {
                $result.Errors += ("重命名 " + $cip.Name + " 失败：" + $_.Exception.Message)
                Write-Log ("重命名 " + $cip.Name + " 失败：" + $_.Exception.Message) 'WARN'
            }
        }
        if ($result.CiRenamed -gt 0) {
            Write-Log ("已改名 Active 策略文件 " + $result.CiRenamed + " 个") 'OK'
        }
    }

    # 3. SkuPolicyRequired
    if ($Ctx.Simulated) {
        if ($DryRun) {
            Write-Log '[DryRun] 将把（模拟）SkuPolicyRequired 置 0' 'INFO'
        } else {
            try {
                $regDir = Split-Path -Parent $Ctx.RegFile
                if (-not (Test-Path -LiteralPath $regDir)) { New-Item -ItemType Directory -Path $regDir -Force | Out-Null }
                Set-Content -LiteralPath $Ctx.RegFile -Value '0' -Encoding ASCII
                $result.RegWritten = $true
                Write-Log '已把（模拟）SkuPolicyRequired 置 0' 'OK'
            } catch {
                $result.Errors += ("写入模拟注册表失败：" + $_.Exception.Message)
                Write-Log ("写入模拟注册表失败：" + $_.Exception.Message) 'ERR'
            }
        }
    } else {
        if ($DryRun) {
            Write-Log '[DryRun] 将把 HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy\SkuPolicyRequired 置 0' 'INFO'
        } else {
            try {
                $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy'
                if (-not (Test-Path -LiteralPath $key)) {
                    New-Item -Path $key -Force -ErrorAction Stop | Out-Null
                }
                $cur = $null
                try { $cur = (Get-ItemProperty -Path $key -Name 'SkuPolicyRequired' -ErrorAction Stop).SkuPolicyRequired } catch { }
                if ($null -eq $cur) {
                    New-ItemProperty -Path $key -Name 'SkuPolicyRequired' -Value 0 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
                } else {
                    Set-ItemProperty -Path $key -Name 'SkuPolicyRequired' -Value 0 -Type DWord -ErrorAction Stop
                }
                $result.RegWritten = $true
                $result.NeedRestart = $true
                Write-Log '已把 SkuPolicyRequired 置 0' 'OK'
            } catch {
                $result.Errors += ("写注册表失败：" + $_.Exception.Message)
                Write-Log ("写注册表失败：" + $_.Exception.Message) 'ERR'
            }
        }
    }

    return $result
}

# ------------------------------------------------------------------ 回滚
function Restore-SModePolicy {
    param($Ctx, $State)

    $ok = 0
    $bad = 0

    # 1. 找最新备份
    $backupBase = Join-Path $Ctx.ProgramData 'JiYuKiller\sbackup'
    $latest = $null
    if (Test-Path -LiteralPath $backupBase) {
        $latest = Get-ChildItem -LiteralPath $backupBase -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending | Select-Object -First 1
    }
    if ($latest) {
        Write-Log ("使用备份：" + $latest.FullName) 'INFO'
        $siBak = Join-Path $latest.FullName 'SiPolicy.p7b'
        if (Test-Path -LiteralPath $siBak) {
            $dest = $State.SiPolicyPath
            if ($DryRun) {
                Write-Log ("[DryRun] 将恢复 " + $dest) 'INFO'
            } else {
                [void](Grant-FullControl -Path (Split-Path -Parent $dest) -Ctx $Ctx)
                try {
                    Copy-Item -LiteralPath $siBak -Destination $dest -Force -ErrorAction Stop
                    Write-Log ('已恢复 SiPolicy.p7b') 'OK'; $ok++
                } catch { Write-Log ("恢复 SiPolicy.p7b 失败：" + $_.Exception.Message) 'WARN'; $bad++ }
            }
        }
    } else {
        Write-Log '没找到备份目录，改用 .jykbak 反改名' 'WARN'
    }

    # 2. 把 .jykbak 改回原名
    $pairs = @()
    if (Test-Path -LiteralPath $Ctx.CodeIntegrity) {
        $pairs += Get-ChildItem -LiteralPath $Ctx.CodeIntegrity -Filter '*.jykbak' -File -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $Ctx.CiPolicies) {
        $pairs += Get-ChildItem -LiteralPath $Ctx.CiPolicies -Filter '*.jykbak' -File -ErrorAction SilentlyContinue
    }
    foreach ($f in $pairs) {
        $orig = $f.FullName.Substring(0, $f.FullName.Length - '.jykbak'.Length)
        if ($DryRun) {
            Write-Log ("[DryRun] 将把 " + $f.Name + " 改回 " + (Split-Path -Leaf $orig)) 'INFO'
            continue
        }
        try {
            if (Test-Path -LiteralPath $orig) { Remove-Item -LiteralPath $orig -Force -ErrorAction SilentlyContinue }
            Rename-Item -LiteralPath $f.FullName -NewName (Split-Path -Leaf $orig) -Force -ErrorAction Stop
            $ok++
        } catch { Write-Log ("恢复 " + $f.Name + " 失败：" + $_.Exception.Message) 'WARN'; $bad++ }
    }

    # 3. 注册表
    if ($Ctx.Simulated) {
        if (-not $DryRun) {
            $regDir = Split-Path -Parent $Ctx.RegFile
            if (-not (Test-Path -LiteralPath $regDir)) { New-Item -ItemType Directory -Path $regDir -Force | Out-Null }
            Set-Content -LiteralPath $Ctx.RegFile -Value '1' -Encoding ASCII
            Write-Log '已把（模拟）SkuPolicyRequired 恢复为 1' 'OK'
        }
    } else {
        if ($DryRun) {
            Write-Log '[DryRun] 将把 SkuPolicyRequired 恢复为 1' 'INFO'
        } else {
            try {
                Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name 'SkuPolicyRequired' -Value 1 -Type DWord -ErrorAction Stop
                Write-Log '已把 SkuPolicyRequired 恢复为 1' 'OK'
            } catch { Write-Log ("恢复注册表失败：" + $_.Exception.Message) 'WARN'; $bad++ }
        }
    }

    Write-Log ("回滚完成：成功 " + $ok + " 项，失败 " + $bad + " 项")
    return ($bad -eq 0)
}

# ------------------------------------------------------------------ 运行时与软件
function Get-DotnetDesktopRuntime {
    $found = @()
    try {
        $dotnet = $null
        $probeDirs = @()
        if ($env:ProgramFiles) { $probeDirs += $env:ProgramFiles }
        if (${env:ProgramFiles(x86)}) { $probeDirs += ${env:ProgramFiles(x86)} }
        foreach ($d in $probeDirs) {
            $c = Join-Path $d 'dotnet\dotnet.exe'
            if (Test-Path -LiteralPath $c) { $dotnet = $c; break }
        }
        if (-not $dotnet) {
            $cmd = Get-Command dotnet -ErrorAction SilentlyContinue
            if ($cmd) { $dotnet = $cmd.Source }
        }
        if ($dotnet) {
            $out = & $dotnet --list-runtimes 2>&1
            foreach ($line in $out) {
                if ("$line" -match '^Microsoft\.WindowsDesktop\.App\s+(\d+)\.') {
                    $found += "$line"
                }
            }
        }
    } catch { }

    if ($found.Count -eq 0) {
        # 直接看目录（精简系统常把 dotnet 装在别处）
        $bases = @()
        if ($env:ProgramFiles) { $bases += (Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.WindowsDesktop.App') }
        if (${env:ProgramFiles(x86)}) { $bases += (Join-Path ${env:ProgramFiles(x86)} 'dotnet\shared\Microsoft.WindowsDesktop.App') }
        foreach ($base in $bases) {
            if (Test-Path -LiteralPath $base) {
                foreach ($d in (Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue)) {
                    $found += ('Microsoft.WindowsDesktop.App ' + $d.Name + ' (目录)')
                }
            }
        }
    }

    $has10 = @($found | Where-Object { $_ -match '\s10\.' }).Count -gt 0
    return [pscustomobject]@{ All = $found; Has10 = $has10 }
}

function Find-JiYuKillerApp {
    param([string]$Explicit)

    if ($Explicit) {
        if (Test-Path -LiteralPath $Explicit) { return (Resolve-Path -LiteralPath $Explicit).Path }
        Write-Log ("指定的 AppPath 不存在：" + $Explicit) 'WARN'
    }

    $here = Split-Path -Parent $PSCommandPath
    $patterns = @(
        'JiYuKiller-*-setup-x64.exe',
        'JiYuKiller-*-setup-x86.exe',
        'JiYuKiller-*-portable-x64.exe',
        'JiYuKiller-*-portable-x86.exe',
        'JiYuKiller.exe',
        'JiYuKiller.App.exe'
    )
    $dirs = New-Object System.Collections.ArrayList
    [void]$dirs.Add($here)
    if ($env:USERPROFILE) {
        [void]$dirs.Add((Join-Path $env:USERPROFILE 'Downloads'))
        [void]$dirs.Add((Join-Path $env:USERPROFILE 'Desktop'))
    }
    foreach ($d in @('C:\JiYuKiller', 'D:\JiYuKiller')) { [void]$dirs.Add($d) }

    foreach ($d in $dirs) {
        if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
        foreach ($p in $patterns) {
            $hit = Get-ChildItem -LiteralPath $d -Filter $p -File -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($hit) { return $hit.FullName }
        }
    }
    return $null
}

function Start-JiYuKiller {
    param([string]$Path)

    if ($DryRun) {
        Write-Log ("[DryRun] 将运行：" + $Path) 'INFO'
        return $true
    }

    $name = Split-Path -Leaf $Path
    try {
        if ($name -match 'setup') {
            Write-Log ("以静默方式安装：" + $name) 'INFO'
            $p = Start-Process -FilePath $Path -ArgumentList '--silent' -PassThru -Wait -ErrorAction Stop
            Write-Log ("安装程序退出码：" + $p.ExitCode)
            $installed = Join-Path $env:ProgramFiles 'JiYuKiller\JiYuKiller.exe'
            if (-not (Test-Path -LiteralPath $installed) -and ${env:ProgramFiles(x86)}) {
                $alt = Join-Path ${env:ProgramFiles(x86)} 'JiYuKiller\JiYuKiller.exe'
                if (Test-Path -LiteralPath $alt) { $installed = $alt }
            }
            if (Test-Path -LiteralPath $installed) {
                Write-Log ("已安装：" + $installed) 'OK'
                Start-Process -FilePath $installed -ArgumentList '--launch' -ErrorAction SilentlyContinue | Out-Null
                Write-Log '已启动 JiYuKiller（首次启动会要求确认免责声明）' 'OK'
                return $true
            }
            Write-Log '安装完成但没找到 JiYuKiller.exe，请手动从开始菜单启动' 'WARN'
            return $false
        }

        Write-Log ("直接运行：" + $name) 'INFO'
        Start-Process -FilePath $Path -ErrorAction Stop | Out-Null
        Write-Log '已启动（首次启动会解压并显示免责声明）' 'OK'
        return $true
    } catch {
        Write-Log ("启动失败：" + $_.Exception.Message) 'ERR'
        return $false
    }
}

function Add-FirewallRule {
    param($Ctx)
    if ($DryRun -or -not $Ctx.IsAdmin) { return }
    try {
        $netsh = Join-Path $env:SystemRoot 'System32\netsh.exe'
        if (-not (Test-Path -LiteralPath $netsh)) { return }
        & $netsh advfirewall firewall delete rule name="JiYuKiller" 2>&1 | Out-Null
        $exe = if (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'JiYuKiller\JiYuKiller.exe')) {
            Join-Path $env:ProgramFiles 'JiYuKiller\JiYuKiller.exe'
        } else { $null }
        if ($exe) {
            & $netsh advfirewall firewall add rule name="JiYuKiller" dir=in action=allow program="$exe" enable=yes profile=any 2>&1 | Out-Null
            Write-Log '已添加防火墙放行规则（JiYuKiller）' 'OK'
        }
    } catch { }
}

function Invoke-Restart {
    param($Ctx)
    if ($DryRun -or $Ctx.Simulated) {
        Write-Log '[DryRun/模拟] 跳过重启' 'INFO'
        return
    }
    if ($NoRestart) {
        Write-Log '按 -NoRestart 要求不自动重启；请手动重启后再运行本脚本加 -PostReboot' 'WARN'
        return
    }
    Write-Host ''
    Write-Host '策略已改写，需要重启才会生效。' -ForegroundColor Yellow
    Write-Host '重启后请再次运行本脚本：  ExitSMode-AndRun.bat -PostReboot' -ForegroundColor Yellow
    $ans = Read-Host '现在重启吗？(Y/N)'
    if ($ans -match '^[Yy]') {
        Write-Log '正在重启…' 'INFO'
        Restart-Computer -Force
    } else {
        Write-Log '已取消重启。请稍后自行重启，再运行本脚本加 -PostReboot' 'WARN'
    }
}

# ------------------------------------------------------------------ 主流程
Write-Host ''
Write-Host '=========================================================' -ForegroundColor Cyan
Write-Host ('  JiYuKiller - 退出 S 模式并运行工具  v' + $script:ScriptVersion) -ForegroundColor Cyan
Write-Host '=========================================================' -ForegroundColor Cyan

try {
    $ctx = Get-Context
} catch {
    Write-Log ("初始化失败：" + $_.Exception.Message) 'ERR'
    Save-Log
    exit 2
}

$state = Get-SModeState -Ctx $ctx
$script:Ctx = $ctx
Show-Report -Ctx $ctx -State $state

if ($ctx.LanguageMode -eq 'ConstrainedLanguage') {
    Write-Log '当前 PowerShell 处于受限语言模式（S 模式的典型表现），脚本已按纯 cmdlet 实现，可继续执行' 'INFO'
}
if (-not $ctx.IsAdmin -and -not $ctx.Simulated -and -not $DryRun) {
    Write-Log '当前不是管理员。请关闭本窗口，右键 ExitSMode-AndRun.bat → 以管理员身份运行' 'ERR'
    Save-Log
    exit 3
}
if (-not $ctx.IsAdmin -and $DryRun) {
    Write-Log '当前不是管理员，-DryRun 只做只读体检，可以继续' 'INFO'
}

# ---------- 回滚 ----------
if ($Rollback) {
    Write-Log '进入回滚流程' 'STEP'
    $okRollback = Restore-SModePolicy -Ctx $ctx -State $state
    Save-Log
    if ($DryRun) { Write-Log '[DryRun] 未做任何修改' 'INFO' }
    Invoke-Restart -Ctx $ctx
    if ($okRollback) { exit 0 } else { exit 1 }
}

# ---------- 重启后验证 ----------
if ($PostReboot) {
    Write-Log '进入重启后验证流程' 'STEP'
    if ($state.IsSMode -eq 'No') {
        Write-Log 'S 模式策略已解除（SkuPolicyRequired=0 且 SiPolicy.p7b 不在位）' 'OK'
    } elseif ($state.IsSMode -eq 'Maybe') {
        Write-Log '策略只解除了一部分，仍能看到 S 模式痕迹（见上方依据）' 'WARN'
        Write-Log '如第三方程序仍被拦，请运行 ExitSMode-AndRun.bat 再执行一次（可能需要清掉 .cip）' 'INFO'
    } else {
        Write-Log 'S 模式仍然生效。可能原因：策略被组策略/系统更新写回、或 Secure Boot 下的 VbsSiPolicy 仍强制' 'ERR'
        Write-Log '处理建议：1) 再执行一次本脚本  2) 检查 C:\Windows\System32\CodeIntegrity 下的 *.jykbak 是否被还原  3) 关闭 Secure Boot 后重试' 'INFO'
    }

    $rt = Get-DotnetDesktopRuntime
    if ($rt.Has10) {
        Write-Log '.NET 10 Desktop Runtime 已存在' 'OK'
        foreach ($l in $rt.All) { Write-Host ('        ' + $l) -ForegroundColor DarkGray }
    } else {
        Write-Log '.NET 10 Desktop Runtime 未安装 —— 本软件是框架依赖发布，必须先装它' 'ERR'
        Write-Host '        下载（任选其一，约 55 MB）：' -ForegroundColor Yellow
        Write-Host '          winget install Microsoft.DotNet.DesktopRuntime.10' -ForegroundColor Yellow
        Write-Host '          https://dotnet.microsoft.com/download/dotnet/10.0' -ForegroundColor Yellow
        Write-Host '        （上面两条链接要能上网；机房离线环境请把安装包一起拷过来）' -ForegroundColor Yellow
    }

    if (-not $SkipApp) {
        $app = Find-JiYuKillerApp -Explicit $AppPath
        if ($app) {
            [void](Start-JiYuKiller -Path $app)
            Add-FirewallRule -Ctx $ctx
        } else {
            Write-Log '没找到 JiYuKiller 安装包，请用 -AppPath 指定路径' 'WARN'
        }
    }

    Save-Log
    Write-Host ''
    if ($script:Failures -eq 0) {
        Write-Host ('全部完成（警告 ' + $script:Warnings + ' 条）') -ForegroundColor Green
        exit 0
    }
    Write-Host ('完成，但有 ' + $script:Failures + ' 个问题需要处理（见上方 [X]）') -ForegroundColor Yellow
    exit 1
}

# ---------- 解除 S 模式 ----------
if ($state.IsSMode -eq 'No') {
    if ($DryRun) {
        Write-Log '本机不在 S 模式，-DryRun 预演结束：无需任何操作' 'OK'
        if (-not $SkipApp) {
            $app = Find-JiYuKillerApp -Explicit $AppPath
            if ($app) { Write-Log ('[DryRun] 正式运行时会启动：' + $app) 'INFO' }
            else { Write-Log '没找到 JiYuKiller 安装包（可用 -AppPath 指定）' 'WARN' }
        }
        Save-Log
        exit 0
    }
    Write-Log '当前系统不在 S 模式，无需修改策略' 'OK'
    if (-not $SkipApp) {
        $app = Find-JiYuKillerApp -Explicit $AppPath
        if ($app) {
            [void](Start-JiYuKiller -Path $app)
        } else {
            Write-Log '没找到 JiYuKiller 安装包，跳过启动（用 -AppPath 指定）' 'WARN'
        }
    }
    Save-Log
    exit 0
}

Write-Log '开始解除 S 模式' 'STEP'

if ($DryRun) {
    Write-Log ('[DryRun] 将把策略备份到：' + (Join-Path $ctx.ProgramData 'JiYuKiller\sbackup')) 'INFO'
    $backup = $null
} else {
    $backup = New-Backup -Ctx $ctx -State $state
    if ($backup) {
        Write-Log ("备份目录：" + $backup) 'OK'
    } else {
        Write-Log '备份失败，但操作可逆（策略文件是改名不是删除），继续' 'WARN'
    }
}

$res = Disable-SModePolicy -Ctx $ctx -State $state

Write-Log '结果汇总' 'STEP'
Write-Log ("SiPolicy 已改名 : " + $res.PolicyRenamed)
Write-Log ("Active 策略改名 : " + $res.CiRenamed + " 个")
Write-Log ("注册表已写入    : " + $res.RegWritten)

if ($res.Errors.Count -gt 0) {
    Write-Log '失败项' 'STEP'
    foreach ($e in $res.Errors) { Write-Log $e 'ERR' }
}

Save-Log

if ($DryRun) {
    Write-Host ''
    Write-Host '这是 -DryRun 试运行，未修改任何文件或注册表。' -ForegroundColor Yellow
    Write-Host '确认无误后去掉 -DryRun 再执行一次。' -ForegroundColor Yellow
    exit 0
}

if ($res.NeedRestart) {
    Invoke-Restart -Ctx $ctx
    exit 0
}

Write-Log '没有任何需要修改的项目，退出' 'WARN'
exit 0
