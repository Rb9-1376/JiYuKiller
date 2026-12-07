#Requires -Version 5.1
<#
    Test-ExitSMode.ps1  -  ExitSMode-AndRun.ps1 的自动化测试

    思路：主脚本支持 -Simulate -SimulateRoot，把 CodeIntegrity 目录与
    SkuPolicyRequired 注册表值都搬到临时目录里，所以可以在不改动真实系统的
    前提下，完整跑「检测 / 备份 / 改名 / 写注册表 / 回滚 / 重启后验证」全流程。

    运行： powershell -ExecutionPolicy Bypass -File .\Test-ExitSMode.ps1
    退出码：0 = 全部通过，1 = 有失败
#>
[CmdletBinding()]
param(
    [string]$WorkRoot
)

$ErrorActionPreference = 'Continue'
$script:Pass = 0
$script:Fail = 0
$script:CaseResults = New-Object System.Collections.ArrayList

function Write-Case {
    param([string]$Name, [bool]$Ok, [string]$Detail = '')
    if ($Ok) {
        $script:Pass++
        Write-Host ("  [PASS] " + $Name) -ForegroundColor Green
        if ($Detail) { Write-Host ("         " + $Detail) -ForegroundColor DarkGray }
    } else {
        $script:Fail++
        Write-Host ("  [FAIL] " + $Name) -ForegroundColor Red
        if ($Detail) { Write-Host ("         " + $Detail) -ForegroundColor Yellow }
    }
    [void]$script:CaseResults.Add([pscustomobject]@{ Name = $Name; Ok = $Ok; Detail = $Detail })
}

function New-SimEnv {
    param(
        [string]$Root,
        [int]$SkuValue = 1,
        [bool]$SiPolicy = $true,
        [int]$CiCount = 2,
        [bool]$CreateCiDir = $true
    )
    if (Test-Path -LiteralPath $Root) { Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue }
    $ci = Join-Path $Root 'System32\CodeIntegrity'
    $active = Join-Path $ci 'CiPolicies\Active'
    New-Item -ItemType Directory -Path $ci -Force | Out-Null
    if ($CreateCiDir) { New-Item -ItemType Directory -Path $active -Force | Out-Null }
    if ($SiPolicy) {
        Set-Content -LiteralPath (Join-Path $ci 'SiPolicy.p7b') -Value 'FAKE-SI-POLICY' -Encoding ASCII
    }
    for ($i = 1; $i -le $CiCount; $i++) {
        Set-Content -LiteralPath (Join-Path $active ("{0000000" + $i + "}-FAKE.cip")) -Value ('FAKE-CIP-' + $i) -Encoding ASCII
    }
    $regDir = Join-Path $Root 'registry'
    New-Item -ItemType Directory -Path $regDir -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $regDir 'SkuPolicyRequired.txt') -Value ([string]$SkuValue) -Encoding ASCII
    New-Item -ItemType Directory -Path (Join-Path $Root 'ProgramData') -Force | Out-Null
    return $Root
}

function Invoke-Main {
    param([string[]]$MainArgs)
    $ps1 = Join-Path $PSScriptRoot 'ExitSMode-AndRun.ps1'
    $out = & powershell -NoProfile -ExecutionPolicy Bypass -File $ps1 @MainArgs 2>&1
    $code = $LASTEXITCODE
    return [pscustomobject]@{ Output = ($out | Out-String); Code = $code }
}

if (-not $WorkRoot) {
    $WorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('jyk-s-mode-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
}
New-Item -ItemType Directory -Path $WorkRoot -Force | Out-Null

Write-Host ''
Write-Host '=========================================================' -ForegroundColor Cyan
Write-Host '  ExitSMode-AndRun.ps1 - 自动化测试' -ForegroundColor Cyan
Write-Host ('  工作目录：' + $WorkRoot) -ForegroundColor Cyan
Write-Host '=========================================================' -ForegroundColor Cyan

# ---------------------------------------------------------------- 1. 检测：S 模式
Write-Host ''
Write-Host '[1] 检测逻辑：S 模式机器' -ForegroundColor Cyan
$env1 = New-SimEnv -Root (Join-Path $WorkRoot 'case1') -SkuValue 1 -SiPolicy $true -CiCount 2
$r1 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env1, '-DryRun')
Write-Case '判据命中 S 模式' ($r1.Output -match 'S 模式判定\s*:\s*Yes') ("exit=" + $r1.Code)
Write-Case '列出了判定依据' ($r1.Output -match 'SkuPolicyRequired=1') ''
Write-Case 'Active *.cip 计数正确' ($r1.Output -match 'Active \*\.cip\s*:\s*2 个') ''

# ---------------------------------------------------------------- 2. DryRun 不修改
Write-Host ''
Write-Host '[2] -DryRun 不得修改任何东西' -ForegroundColor Cyan
$si1 = Join-Path $env1 'System32\CodeIntegrity\SiPolicy.p7b'
$reg1 = Join-Path $env1 'registry\SkuPolicyRequired.txt'
Write-Case 'SiPolicy.p7b 仍在原位' (Test-Path -LiteralPath $si1) ''
Write-Case '注册表值仍为 1' (((Get-Content -LiteralPath $reg1) | Select-Object -First 1).Trim() -eq '1') ''
Write-Case '没有产生 .jykbak' (-not (Test-Path -LiteralPath ($si1 + '.jykbak'))) ''
Write-Case 'exit 0' ($r1.Code -eq 0) ("exit=" + $r1.Code)

# ---------------------------------------------------------------- 3. 真正执行（模拟）
Write-Host ''
Write-Host '[3] 执行解除（模拟环境）' -ForegroundColor Cyan
$r3 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env1, '-SkipApp')
Write-Case 'exit 0' ($r3.Code -eq 0) ("exit=" + $r3.Code)
Write-Case 'SiPolicy.p7b 已改名' ((Test-Path -LiteralPath ($si1 + '.jykbak')) -and -not (Test-Path -LiteralPath $si1)) ''
Write-Case '2 个 .cip 已改名' (@(Get-ChildItem -LiteralPath (Join-Path $env1 'System32\CodeIntegrity\CiPolicies\Active') -Filter '*.cip.jykbak' -File).Count -eq 2) ''
Write-Case 'SkuPolicyRequired 已置 0' (((Get-Content -LiteralPath $reg1) | Select-Object -First 1).Trim() -eq '0') ''
Write-Case '备份目录含 SiPolicy.p7b' (@(Get-ChildItem -LiteralPath (Join-Path $env1 'ProgramData\JiYuKiller\sbackup') -Recurse -Filter 'SiPolicy.p7b' -File).Count -ge 1) ''
Write-Case '备份目录含清单与 README' ((@(Get-ChildItem -LiteralPath (Join-Path $env1 'ProgramData\JiYuKiller\sbackup') -Recurse -Filter 'CiPolicies-Active.txt' -File).Count -ge 1) -and (@(Get-ChildItem -LiteralPath (Join-Path $env1 'ProgramData\JiYuKiller\sbackup') -Recurse -Filter 'README.txt' -File).Count -ge 1)) ''
Write-Case '日志文件已生成' (@(Get-ChildItem -LiteralPath (Join-Path $env1 'ProgramData\JiYuKiller\logs') -Filter 'exit-s-mode-*.log' -File -ErrorAction SilentlyContinue).Count -ge 1) ''

# ---------------------------------------------------------------- 4. 重启后验证
Write-Host ''
Write-Host '[4] -PostReboot 验证（已解除）' -ForegroundColor Cyan
$r4 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env1, '-PostReboot', '-SkipApp')
Write-Case '识别为已解除 S 模式' ($r4.Output -match 'S 模式判定\s*:\s*No') ''
Write-Case '输出「已解除」结论' ($r4.Output -match 'S 模式策略已解除') ''
Write-Case '检查 .NET 运行时' ($r4.Output -match 'Desktop Runtime') ''

# ---------------------------------------------------------------- 5. 幂等
Write-Host ''
Write-Host '[5] 幂等性：对已解除的环境再执行一次' -ForegroundColor Cyan
$r5 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env1, '-SkipApp')
Write-Case 'exit 0' ($r5.Code -eq 0) ("exit=" + $r5.Code)
Write-Case '报告无需修改' (($r5.Output -match '不需要修改') -or ($r5.Output -match '无需修改')) ''

# ---------------------------------------------------------------- 6. 回滚
Write-Host ''
Write-Host '[6] -Rollback 回滚' -ForegroundColor Cyan
$r6 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env1, '-Rollback')
Write-Case 'exit 0' ($r6.Code -eq 0) ("exit=" + $r6.Code)
Write-Case 'SiPolicy.p7b 已恢复原名' (Test-Path -LiteralPath $si1) ''
Write-Case '.jykbak 已消失' (-not (Test-Path -LiteralPath ($si1 + '.jykbak'))) ''
Write-Case 'SkuPolicyRequired 恢复为 1' (((Get-Content -LiteralPath $reg1) | Select-Object -First 1).Trim() -eq '1') ''
Write-Case '.cip 全部恢复' (@(Get-ChildItem -LiteralPath (Join-Path $env1 'System32\CodeIntegrity\CiPolicies\Active') -Filter '*.cip.jykbak' -File -ErrorAction SilentlyContinue).Count -eq 0) ''

# ---------------------------------------------------------------- 7. 非 S 模式机器
Write-Host ''
Write-Host '[7] 非 S 模式机器：不得改动' -ForegroundColor Cyan
$env7 = New-SimEnv -Root (Join-Path $WorkRoot 'case7') -SkuValue 0 -SiPolicy $false -CiCount 0
$r7 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env7, '-SkipApp')
Write-Case '判定为 No' ($r7.Output -match 'S 模式判定\s*:\s*No') ''
Write-Case '声明无需修改策略' ($r7.Output -match '不在 S 模式') ''
Write-Case 'exit 0' ($r7.Code -eq 0) ("exit=" + $r7.Code)
Write-Case '注册表保持 0' (((Get-Content -LiteralPath (Join-Path $env7 'registry\SkuPolicyRequired.txt')) | Select-Object -First 1).Trim() -eq '0') ''

# ---------------------------------------------------------------- 8. 部分状态：只有 SiPolicy
Write-Host ''
Write-Host '[8] 半解除状态：只有 SiPolicy.p7b 在位' -ForegroundColor Cyan
$env8 = New-SimEnv -Root (Join-Path $WorkRoot 'case8') -SkuValue 0 -SiPolicy $true -CiCount 1
$r8 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env8, '-SkipApp')
Write-Case '判定为 Maybe' ($r8.Output -match 'S 模式判定\s*:\s*Maybe') ''
Write-Case '仍然执行了改名' (Test-Path -LiteralPath (Join-Path $env8 'System32\CodeIntegrity\SiPolicy.p7b.jykbak')) ''

# ---------------------------------------------------------------- 9. 部分状态：只有注册表
Write-Host ''
Write-Host '[9] 半解除状态：只有 SkuPolicyRequired=1' -ForegroundColor Cyan
$env9 = New-SimEnv -Root (Join-Path $WorkRoot 'case9') -SkuValue 1 -SiPolicy $false -CiCount 0
$r9 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env9, '-SkipApp')
Write-Case '判定为 Maybe' ($r9.Output -match 'S 模式判定\s*:\s*Maybe') ''
Write-Case '注册表被置 0' (((Get-Content -LiteralPath (Join-Path $env9 'registry\SkuPolicyRequired.txt')) | Select-Object -First 1).Trim() -eq '0') ''

# ---------------------------------------------------------------- 10. 缺 CiPolicies 目录
Write-Host ''
Write-Host '[10] 精简系统：缺少 CiPolicies\Active 目录' -ForegroundColor Cyan
$env10 = New-SimEnv -Root (Join-Path $WorkRoot 'case10') -SkuValue 1 -SiPolicy $true -CiCount 0 -CreateCiDir $false
$r10 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env10, '-SkipApp')
Write-Case '不因缺目录而失败 (exit 0)' ($r10.Code -eq 0) ("exit=" + $r10.Code)
Write-Case 'SiPolicy 仍被改名' (Test-Path -LiteralPath (Join-Path $env10 'System32\CodeIntegrity\SiPolicy.p7b.jykbak')) ''

# ---------------------------------------------------------------- 11. 参数校验
Write-Host ''
Write-Host '[11] 参数校验：-Simulate 缺 -SimulateRoot' -ForegroundColor Cyan
$r11 = Invoke-Main -MainArgs @('-Simulate', '-SkipApp')
Write-Case '拒绝执行 (exit 2)' ($r11.Code -eq 2) ("exit=" + $r11.Code)
Write-Case '给出明确报错' ($r11.Output -match 'SimulateRoot') ''

# ---------------------------------------------------------------- 12. 真实环境 DryRun（非管理员）
Write-Host ''
Write-Host '[12] 真实环境 -DryRun（当前进程权限）' -ForegroundColor Cyan
$isAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    $isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { }
$r12 = Invoke-Main -MainArgs @('-DryRun', '-SkipApp')
Write-Case 'DryRun 不修改系统（exit 0）' ($r12.Code -eq 0) ("exit=" + $r12.Code + " / admin=" + $isAdmin)
Write-Case '输出了环境体检表' ($r12.Output -match '环境体检') ''
Write-Case '输出了 S 模式判定' ($r12.Output -match 'S 模式判定') ''

# ---------------------------------------------------------------- 13. 非管理员时应拒绝
Write-Host ''
Write-Host '[13] 非管理员运行（真实环境）应拒绝修改' -ForegroundColor Cyan
if (-not $isAdmin) {
    $r13 = Invoke-Main -MainArgs @('-SkipApp', '-NoRestart')
    Write-Case '非管理员被拒绝 (exit 3)' ($r13.Code -eq 3) ("exit=" + $r13.Code)
    Write-Case '提示以管理员身份运行' ($r13.Output -match '管理员') ''
} else {
    Write-Host '  [SKIP] 当前进程已是管理员，跳过此用例' -ForegroundColor DarkGray
}

# ---------------------------------------------------------------- 14. DryRun 在非 S 模式机器上应直接结束
Write-Host ''
Write-Host '[14] -DryRun 在非 S 模式机器上：不再进入解除流程' -ForegroundColor Cyan
$env14 = New-SimEnv -Root (Join-Path $WorkRoot 'case14') -SkuValue 0 -SiPolicy $false -CiCount 0
$r14 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env14, '-DryRun', '-SkipApp')
Write-Case 'exit 0' ($r14.Code -eq 0) ("exit=" + $r14.Code)
Write-Case '提示无需任何操作' ($r14.Output -match '无需任何操作') ''
Write-Case '未创建备份目录' (-not (Test-Path -LiteralPath (Join-Path $env14 'ProgramData\JiYuKiller\sbackup'))) ''
Write-Case '没有 "需要管理员权限" 之类误报' (-not ($r14.Output -match '需要管理员权限')) ''

# ---------------------------------------------------------------- 15. DryRun 在 S 模式机器上：预演不落盘
Write-Host ''
Write-Host '[15] -DryRun 在 S 模式机器上：只预演，不备份不修改' -ForegroundColor Cyan
$env15 = New-SimEnv -Root (Join-Path $WorkRoot 'case15') -SkuValue 1 -SiPolicy $true -CiCount 2
$r15 = Invoke-Main -MainArgs @('-Simulate', '-SimulateRoot', $env15, '-DryRun', '-SkipApp')
Write-Case 'exit 0' ($r15.Code -eq 0) ("exit=" + $r15.Code)
Write-Case '打印了预演动作' ($r15.Output -match '\[DryRun\]') ''
Write-Case '未创建备份目录' (-not (Test-Path -LiteralPath (Join-Path $env15 'ProgramData\JiYuKiller\sbackup'))) ''
Write-Case '策略文件未被改名' (-not (Test-Path -LiteralPath (Join-Path $env15 'System32\CodeIntegrity\SiPolicy.p7b.jykbak'))) ''
Write-Case '注册表仍为 1' (((Get-Content -LiteralPath (Join-Path $env15 'registry\SkuPolicyRequired.txt')) | Select-Object -First 1).Trim() -eq '1') ''

# ---------------------------------------------------------------- 汇总
Write-Host ''
Write-Host '=========================================================' -ForegroundColor Cyan
Write-Host ('  结果：' + $script:Pass + ' 通过 / ' + $script:Fail + ' 失败') -ForegroundColor $(if ($script:Fail -eq 0) { 'Green' } else { 'Red' })
Write-Host '=========================================================' -ForegroundColor Cyan

$failed = @($script:CaseResults | Where-Object { -not $_.Ok })
if ($failed.Count -gt 0) {
    Write-Host ''
    Write-Host '失败明细：' -ForegroundColor Yellow
    foreach ($f in $failed) { Write-Host ('  - ' + $f.Name + '  ' + $f.Detail) -ForegroundColor Yellow }
}

Write-Host ''
Write-Host ('模拟环境保留在：' + $WorkRoot) -ForegroundColor DarkGray
if ($script:Fail -eq 0) { exit 0 } else { exit 1 }
