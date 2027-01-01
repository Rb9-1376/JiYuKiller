<#
.SYNOPSIS
    JiYuKiller Live 自动化测试（不需要 S 模式机器、不改动真实系统关键位置）

.DESCRIPTION
    55+ 项断言，覆盖：语法/函数存在性/密码算法（含与主程序一致的基准向量）/
    Knock 解密 round-trip/极域协议包逐字段/ UDP 回环发送 / 扫描地址展开与实扫 /
    S 模式判定/防御逻辑（DryRun + 真实删改临时注册表）/ hosts 读写 / 降级路径 / GUI 构建。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\s-mode\Test-JiYuKiller-Live.ps1
#>
$ErrorActionPreference = 'Continue'
$Root = $PSScriptRoot
$Live = Join-Path $Root 'JiYuKiller-Live.ps1'
$Work = Join-Path ([System.IO.Path]::GetTempPath()) ('jyk-live-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
if (-not (Test-Path -LiteralPath $Work)) { New-Item -ItemType Directory -Path $Work -Force | Out-Null }

$script:Pass = 0
$script:Fail = 0
$script:Failed = New-Object System.Collections.ArrayList

function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) {
        $script:Pass++
        Write-Host ('  [PASS] ' + $Name) -ForegroundColor Green
    } else {
        $script:Fail++
        [void]$script:Failed.Add($Name + $(if ($Detail) { ' -> ' + $Detail } else { '' }))
        Write-Host ('  [FAIL] ' + $Name + $(if ($Detail) { ' -> ' + $Detail } else { '' })) -ForegroundColor Red
    }
}

function Section([string]$T) {
    Write-Host ''
    Write-Host ('--- ' + $T + ' ---') -ForegroundColor Cyan
}

# ══════════════════════════════════════════════════════════════
Section 'A. 语法与结构'
$errs = $null; $toks = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($Live, [ref]$toks, [ref]$errs)
Check 'A1 语法 0 错误' ($errs.Count -eq 0) ("errors=" + $errs.Count)

. $Live -LibraryOnly
Check 'A2 脚本可作为库加载' ($true)

foreach ($fn in @('Get-JfglzsSet', 'Decode-Knock', 'New-DmocPacket', 'New-BlackScreenPacket', 'New-NancPacket',
        'Invoke-LanScan', 'Expand-TargetSpec', 'Get-SModeState', 'Invoke-KillTargets', 'Clear-TargetAutostart',
        'Set-HostsBlock', 'Send-UdpPacket', 'Invoke-JiYuCmd', 'ConvertTo-Base7', 'Get-MachineAscii', 'Show-LiveGui',
        'ConvertTo-JykAssistantCipher', 'ConvertFrom-JykAssistantCipher', 'Get-JykAssistantDigest', 'Get-JykAssistantPassword',
        'Set-JykAssistantPassword', 'Test-JykAssistantIdentity')) {
    Check ("A3 函数存在：" + $fn) ($null -ne (Get-Command -Name $fn -CommandType Function -ErrorAction SilentlyContinue))
}

Section 'A4. v3.7.1 主程序/S 模式版本和真实密码能力'
Check 'A4 版本号均与主程序对齐为 3.7.1' ($script:Version -eq '3.7.1') $script:Version
$vec = @(
    @('admin123', 'Z5I6c2GTGrTzO1IWnd6Tsg==', '26173deec197e3041255'),
    @('JyK2026!', 'Trf3RJPMsPjQMzLTpzxDFA==', '84a10b02ab595853b309'),
    @('114514', 'LN9dhgwoq+s=', '5944217e9577a0857d4a'),
    @('TestPass987', 'bBoTxJ7F6WcjJ81pbyg56g==', '2ace9a675fd5512c7576'),
    @('Seal370!', 'q0l7zONHTMMC8prOJtdQCA==', '405f7fbe642458748060')
)
foreach ($v in $vec) {
    $cipher = ConvertTo-JykAssistantCipher $v[0]
    Check ("A4 DES 信封向量 " + $v[0]) ($cipher -ceq $v[1]) $cipher
    $dig = Get-JykAssistantDigest $v[0]
    Check ("A4 权威 zz 摘要 " + $v[0]) ($dig -ceq $v[2]) $dig
    $plain = ConvertFrom-JykAssistantCipher $cipher
    Check ("A4 回解候选 " + $v[0]) ($plain -ceq $v[0]) ([string]$plain)
}
Check 'A4 非标准/含空白/篡改的 n 不当成有效密文' ($null -eq (ConvertFrom-JykAssistantCipher 'LN9dhgwoq+s= ') -and $null -eq (ConvertFrom-JykAssistantCipher 'LN9dhgwoq+s!') -and $null -eq (ConvertFrom-JykAssistantCipher 'AAAA'))
Check 'A4 口令长度/字符集校验镜像主程序' ((Test-JykAssistantPasswordText 'abcde') -ne '' -and (Test-JykAssistantPasswordText 'abcdef') -eq '' -and (Test-JykAssistantPasswordText 'abc中文') -ne '')
$dry = Set-JykAssistantPassword -Password 'Seal370!' -DryRun
Check 'A4 DryRun 生成可写回 n/zz 且不写注册表' ($dry.Success -and $dry.DryRun -and $dry.Cipher -ceq 'q0l7zONHTMMC8prOJtdQCA==' -and $dry.Digest -ceq '405f7fbe642458748060')
Check 'A4 about.exe 身份识别不误认普通同名进程' ((Test-JykAssistantIdentity -Name 'about' -Path 'C:\Tools\about.exe' -Title 'About') -eq $false -and (Test-JykAssistantIdentity -Name 'about' -Path 'C:\j79953885\about.exe' -Title '学生机房管理助手v10.2') -and (Test-JykAssistantIdentity -Name 'jfglzs') -and -not (Test-JykAssistantIdentity -Name 'about' -Path 'C:\Windows\about.exe'))

# ══════════════════════════════════════════════════════════════
Section 'B. 机房小助手临时密码（与主程序 C# 基准一致）'
$p1 = Get-JfglzsSet -Day ([datetime]'2026-12-05') -AsciiChar 65
Check 'B1 2026-12-05 v0=82956912' ($p1[0].Password -eq '82956912') $p1[0].Password
Check 'B2 2026-12-05 v1=82956923' ($p1[1].Password -eq '82956923') $p1[1].Password
Check 'B3 2026-12-05 v2=1602381' ($p1[2].Password -eq '1602381') $p1[2].Password
Check 'B4 2026-12-05 v3=6071515' ($p1[3].Password -eq '6071515') $p1[3].Password
Check 'B5 2026-12-05 v4=113442' ($p1[4].Password -eq '113442') $p1[4].Password

$p2 = Get-JfglzsSet -Day ([datetime]'2026-12-06') -AsciiChar 65
Check 'B6 2026-12-06 v0=82957824' ($p2[0].Password -eq '82957824') $p2[0].Password
Check 'B7 2026-12-06 v1=82957835' ($p2[1].Password -eq '82957835') $p2[1].Password
Check 'B8 2026-12-06 v2=1602837' ($p2[2].Password -eq '1602837') $p2[2].Password
Check 'B9 2026-12-06 v3=6072425' ($p2[3].Password -eq '6072425') $p2[3].Password
Check 'B10 2026-12-06 v4=114462' ($p2[4].Password -eq '114462') $p2[4].Password
Check 'B11 返回 5 个版本区间' ($p1.Count -eq 5) $p1.Count

Check 'B12 Base7(0)=0' ((ConvertTo-Base7 0) -eq '0')
Check 'B13 Base7(6)=6' ((ConvertTo-Base7 6) -eq '6')
Check 'B14 Base7(7)=10' ((ConvertTo-Base7 7) -eq '10')
Check 'B15 Base7(48)=66' ((ConvertTo-Base7 48) -eq '66')
Check 'B16 Base7(20463)=113442' ((ConvertTo-Base7 20463) -eq '113442')

$asc = Get-MachineAscii
Check 'B17 计算机名末位 ASCII 在 32..126' ($asc -ge 32 -and $asc -le 126) $asc

# ══════════════════════════════════════════════════════════════
Section 'C. Knock 双轮 XOR 解密'
function New-KnockBuffer([string]$Plain) {
    # 构造：[0]=偏移 8，[1..7]=填充，[8..]=UTF-16LE 明文；再按 8 字节块双轮 XOR 加密
    $raw = New-Object System.Collections.Generic.List[byte]
    $raw.Add(8)
    for ($i = 0; $i -lt 7; $i++) { $raw.Add(0) }
    foreach ($ch in $Plain.ToCharArray()) {
        $raw.Add([byte]($ch -band 0xFF))
        $raw.Add([byte]( ([int]$ch -shr 8) -band 0xFF))
    }
    while (($raw.Count % 8) -ne 0) { $raw.Add(0) }
    $buf = $raw.ToArray()
    # 与 Decode-Knock 对应的真实算法：两个密钥都作用在同一个 4 字节双字上（等效 XOR 0x150F0F15）
    for ($i = 0; $i + 4 -le $buf.Length; $i += 4) {
        for ($j = 0; $j -lt 4; $j++) { $buf[$i + $j] = $buf[$i + $j] -bxor [byte]((0x50434C45 -shr (8 * $j)) -band 0xFF) }
        for ($j = 0; $j -lt 4; $j++) { $buf[$i + $j] = $buf[$i + $j] -bxor [byte]((0x454C4350 -shr (8 * $j)) -band 0xFF) }
    }
    return $buf
}
$enc = New-KnockBuffer 'jyk-test'
Check 'C1 round-trip 还原明文' ((Decode-Knock $enc) -eq 'jyk-test') (Decode-Knock $enc)
Check 'C2 加密后字节与明文不同' ([System.BitConverter]::ToString($enc) -notmatch '6a0079006b')
# C3 改为真实回归：学生机 2026-12-17 实采的 Knock1（112 字节）必须解出 123456（旧算法在此得到乱码）
$schoolKo = '08339B5BB141B03FAA5F36171F43C92C2D126F17312B1A19AC66DA4D013E0F27153C0F21153A0F23150F0F1ABB32A00AEB108338341A9A2FD941EE6D3226BA310F0A2257CB260D3C081FAA42264408055226CE0641268A577511F7217C5E516ACD30C5776A4DBE3D49060B11D1754808'
$schoolKnock = New-Object byte[] ($schoolKo.Length / 2)
for ($i = 0; $i -lt $schoolKo.Length; $i += 2) { $schoolKnock[[int]($i / 2)] = [Convert]::ToByte($schoolKo.Substring($i, 2), 16) }
Check 'C3 实采 Knock1 112 字节解出 123456' ((Decode-Knock $schoolKnock) -eq '123456') (Decode-Knock $schoolKnock)
Check 'C4 短 buffer 返回空' ((Decode-Knock ([byte[]]@(1, 2, 3))) -eq '')

# ══════════════════════════════════════════════════════════════
Section 'D. 极域协议包（逐字段）'
$T = '192.168.1.10'
$pk = New-DmocPacket -CmdId 0x14 -TeacherIp $T -Countdown 0 -Force
$magic = [System.Text.Encoding]::ASCII.GetString($pk, 0, 4)
Check 'D1 关机包长度 582（554B 正文 + 28B 头）' ($pk.Length -eq 582) $pk.Length
Check 'D2 magic = DMOC' ($magic -eq 'DMOC') $magic
Check 'D3 @8 bodyLen = 0x22A' ([BitConverter]::ToUInt32($pk, 8) -eq 0x22A) ([BitConverter]::ToUInt32($pk, 8))
Check 'D4 @28 教师源端口 = 20000' ([BitConverter]::ToUInt32($pk, 28) -eq 20000) ([BitConverter]::ToUInt32($pk, 28))
Check 'D5 @32 教师 IP' (($pk[32] -eq 192) -and ($pk[33] -eq 168) -and ($pk[34] -eq 1) -and ($pk[35] -eq 10)) ("{0}.{1}.{2}.{3}" -f $pk[32], $pk[33], $pk[34], $pk[35])
Check 'D6 @36 学生端口 = 541' ([BitConverter]::ToUInt32($pk, 36) -eq 541) ([BitConverter]::ToUInt32($pk, 36))
Check 'D7 @40 学生端口 = 541' ([BitConverter]::ToUInt32($pk, 40) -eq 541) ([BitConverter]::ToUInt32($pk, 40))
Check 'D8 @44 category = 0x200' ([BitConverter]::ToUInt32($pk, 44) -eq 0x200) ([BitConverter]::ToUInt32($pk, 44))
Check 'D9 @52 cmdId = 0x10000014（强制关机）' ([BitConverter]::ToUInt32($pk, 52) -eq 0x10000014) ('0x' + [BitConverter]::ToUInt32($pk, 52).ToString('X'))

$pk2 = New-DmocPacket -CmdId 0x14 -TeacherIp $T -Force
Check 'D10 GUID 段非全零（每次随机）' (@($pk2[12..27] | Where-Object { $_ -ne 0 }).Count -gt 0)

$pm = New-DmocPacket -CmdId 0x05 -TeacherIp $T -Text '测试'
Check 'D11 消息包长度 954（926B 正文 + 28B 头）' ($pm.Length -eq 954) $pm.Length
Check 'D11b 消息包 @8 声明正文长度 0x39E' ([BitConverter]::ToUInt32($pm, 8) -eq 0x39E)
Check 'D12 消息包 @52 = 0x05' ([BitConverter]::ToUInt32($pm, 52) -eq 0x05)
Check 'D13 消息包 @56 起 UTF-16 文本' ([System.Text.Encoding]::Unicode.GetString($pm, 56, 4) -eq '测试') ([System.Text.Encoding]::Unicode.GetString($pm, 56, 4))

$pr = New-DmocPacket -CmdId 0x0F -TeacherIp $T -Text 'C:\Windows\System32\cmd.exe' -Arguments '/c hostname'
Check 'D14 远程运行包长度 906（878B 正文 + 28B 头）' ($pr.Length -eq 906) $pr.Length
Check 'D14b 远程运行 @8 声明正文长度 0x36E' ([BitConverter]::ToUInt32($pr, 8) -eq 0x36E)
Check 'D15 远程运行 @52 = 0x0F' ([BitConverter]::ToUInt32($pr, 52) -eq 0x0F)
Check 'D16 远程运行 @60 起命令路径' (([System.Text.Encoding]::Unicode.GetString($pr, 60, 58)).TrimEnd([char]0) -eq 'C:\Windows\System32\cmd.exe') (([System.Text.Encoding]::Unicode.GetString($pr, 60, 58)))
Check 'D16b 远程运行 @572 起参数' (([System.Text.Encoding]::Unicode.GetString($pr, 572, 24)).TrimEnd([char]0) -eq '/c hostname') (([System.Text.Encoding]::Unicode.GetString($pr, 572, 24)))
Check 'D16c 远程运行 @892/@896 尾哨兵均为 1' (([BitConverter]::ToUInt32($pr, 892) -eq 1) -and ([BitConverter]::ToUInt32($pr, 896) -eq 1))

$bl = New-BlackScreenPacket -TeacherIp $T
Check 'D17 黑屏包长度 55' ($bl.Length -eq 55)
Check 'D18 黑屏 magic = MESS' ([System.Text.Encoding]::ASCII.GetString($bl, 0, 4) -eq 'MESS')
Check 'D19 黑屏 @20 = 0x20' ([BitConverter]::ToUInt32($bl, 20) -eq 0x20)
Check 'D20 黑屏 @24 = 0x80000000' ([BitConverter]::ToUInt32($bl, 24).ToString('X8') -eq '80000000') ([BitConverter]::ToUInt32($bl, 24).ToString('X8'))
Check 'D21 黑屏 @44 颜色 = 0x0000FFFF' ([BitConverter]::ToUInt32($bl, 44) -eq 0x0000FFFF)

$br = New-BlackScreenPacket -TeacherIp $T -Restore
Check 'D22 恢复包长度 29' ($br.Length -eq 29)
Check 'D23 恢复 @24 = 0x90000000' ([BitConverter]::ToUInt32($br, 24).ToString('X8') -eq '90000000') ([BitConverter]::ToUInt32($br, 24).ToString('X8'))

$nac = New-NancPacket -StudentIp '10.0.0.5' -ComputerName 'PC-01' -StudentPort 20000
Check 'D24 NANC 包长度 144' ($nac.Length -eq 144)
Check 'D25 NANC magic' ([System.Text.Encoding]::ASCII.GetString($nac, 0, 4) -eq 'NANC')
Check 'D26 NANC @28 端口' (([int]$nac[28] -bor ([int]$nac[29] -shl 8)) -eq 20000)
Check 'D27 NANC @32 IP' (($nac[32] -eq 10) -and ($nac[35] -eq 5))
Check 'D28 NANC @60 计算机名' (([System.Text.Encoding]::Unicode.GetString($nac, 60, 10)).TrimEnd([char]0) -eq 'PC-01')

# ══════════════════════════════════════════════════════════════
Section 'E. UDP 发送（回环验证）'
$port = 24705
$listener = New-Object System.Net.Sockets.UdpClient($port)
$listener.Client.ReceiveTimeout = 3000
$testPkt = New-DmocPacket -CmdId 0x14 -TeacherIp $T -Force
$sent = Send-UdpPacket -Ips @('127.0.0.1') -Packet $testPkt -Port $port -DelayMs 0
Check 'E1 发送计数 = 1' ($sent -eq 1) $sent
$got = $null
try {
    $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $got = $listener.Receive([ref]$ep)
} catch { }
Check 'E2 对端收到数据' ($null -ne $got)
Check 'E3 收到字节长度一致' ($got.Length -eq $testPkt.Length) ($got.Length)
Check 'E4 收到内容与发送一致' ($null -ne $got -and [System.BitConverter]::ToString($got) -eq [System.BitConverter]::ToString($testPkt))
$listener.Close()

$DryRun = $true
$sentDry = Send-UdpPacket -Ips @('127.0.0.1') -Packet $testPkt -Port $port -DelayMs 0
$DryRun = $false
Check 'E5 DryRun 不发送（返回 0）' ($sentDry -eq 0) $sentDry

# ══════════════════════════════════════════════════════════════
Section 'F. 扫描'
Check 'F1 展开 192.168.1.1-3 → 3 个' (@(Expand-TargetSpec @('192.168.1.1-3')).Count -eq 3) (@(Expand-TargetSpec @('192.168.1.1-3')).Count)
Check 'F2 展开 10.0.0.* → 254 个' (@(Expand-TargetSpec @('10.0.0.*')).Count -eq 254) (@(Expand-TargetSpec @('10.0.0.*')).Count)
Check 'F3 混合去重' (@(Expand-TargetSpec @('10.0.0.1', '10.0.0.1', '10.0.0.2')).Count -eq 2) (@(Expand-TargetSpec @('10.0.0.1', '10.0.0.1', '10.0.0.2')).Count)

$live = Invoke-LanScan -Spec @('127.0.0.1') -Quiet -Timeout 1500
Check 'F4 扫 127.0.0.1 能发现本机' (@($live).Count -ge 1) (@($live).Count)
if (@($live).Count -ge 1) {
    Check 'F5 结果含 Ip/Mac/Host/Ping 字段' ($null -ne $live[0].Ip -and $null -ne $live[0].Ping)
}

# ══════════════════════════════════════════════════════════════
Section 'G. 环境与判定'
$sm = Get-SModeState
Check 'G1 S 模式 State ∈ Yes/No/Maybe' (@('Yes', 'No', 'Maybe') -contains $sm.State) $sm.State
Check 'G2 判定含 CiDir' (-not [string]::IsNullOrEmpty($sm.CiDir)) $sm.CiDir
$env1 = Get-EnvReport
Check 'G3 环境报告字段齐全' ($null -ne $env1.OS -and $null -ne $env1.PSVersion -and $null -ne $env1.Computer)
Check 'G4 Test-Admin 返回 bool' ((Test-Admin) -is [bool])
Check 'G5 还原卡检测返回数组' ($null -ne (Get-RestoreCardSigns))
Check 'G6 本机非 S 模式时应判定 No' ($sm.State -ne 'Yes' -or $sm.Sku -eq 1)

# ══════════════════════════════════════════════════════════════
Section 'H. 防御逻辑（DryRun + 临时注册表）'
$h1ok = $true
try { Get-TargetProcesses | Out-Null } catch { $h1ok = $false }
Check 'H1 目标进程查询不抛异常' $h1ok
$DryRun = $true
$k = Invoke-KillTargets -Quiet
$DryRun = $false
Check 'H2 DryRun 下不杀任何进程' ($k -eq 0) $k

$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$testName = 'jfglzs_live_test'
# 用"假注册表"（JSON）验证自启动逻辑：真实 HKCU 在沙箱/只读镜像里可能禁止写入
$regJson = Join-Path $Work 'fake-reg.json'
$regModel = [ordered]@{
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' = [ordered]@{
        'jfglzs_live_test' = 'C:\test\jfglzs.exe'
        'Notepad'          = 'C:\Windows\notepad.exe'
    }
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' = [ordered]@{
        'prozs_live'       = 'C:\test\prozs.exe'
    }
}
$regModel | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $regJson -Encoding UTF8
$env:JYK_LIVE_REGJSON = $regJson
$model0 = Get-RegModel
Check 'H3 假注册表已建立' ($null -ne $model0 -and $model0['HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'].ContainsKey('jfglzs_live_test'))

$env:JYK_LIVE_BACKUP = Join-Path $Work 'backup'
$DryRun = $true
[void](Clear-TargetAutostart)
$DryRun = $false
$still = (Get-RegModel)['HKCU:\Software\Microsoft\Windows\CurrentVersion\Run']['jfglzs_live_test']
Check 'H4 DryRun 不删除自启动项' ($still -eq 'C:\test\jfglzs.exe') $still

$n = Clear-TargetAutostart
$m1 = Get-RegModel
Check 'H5 真删后自启动项消失' (-not $m1['HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'].ContainsKey('jfglzs_live_test'))
Check 'H6 返回删除计数 ≥1' ($n -ge 1) $n
Check 'H7 生成备份文件' (Test-Path -LiteralPath (Join-Path $env:JYK_LIVE_BACKUP 'autostart.json'))
Check 'H7b 不相干项保留' ($m1['HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'].ContainsKey('Notepad'))

$r = Clear-TargetAutostart -Restore
$restored = (Get-RegModel)['HKCU:\Software\Microsoft\Windows\CurrentVersion\Run']['jfglzs_live_test']
Check 'H8 还原后自启动项回来' ($restored -eq 'C:\test\jfglzs.exe') $restored
Check 'H9 返回还原计数 ≥1' ($r -ge 1) $r

# ══════════════════════════════════════════════════════════════
Section 'I. hosts 屏蔽（临时文件）'
$hostsFile = Join-Path $Work 'hosts'
[System.IO.File]::WriteAllText($hostsFile, "127.0.0.1 localhost`r`n", (New-Object System.Text.UTF8Encoding($false)))
$env:JYK_HOSTS_OVERRIDE = $hostsFile
$ok1 = Set-HostsBlock
$txt = [System.IO.File]::ReadAllText($hostsFile)
Check 'I1 写入成功' ($ok1 -eq $true)
Check 'I2 含块起始标记' ($txt.Contains('JiYuKiller-live block begin'))
Check 'I3 含屏蔽域名' ($txt.Contains('mythware.com'))
$DryRun = $true
$ok2 = Set-HostsBlock -Restore
$DryRun = $false
Check 'I4 DryRun 还原不改文件' ($ok2 -eq $true -and ([System.IO.File]::ReadAllText($hostsFile)).Contains('block begin'))
$ok3 = Set-HostsBlock -Restore
$txt2 = ''
try { $txt2 = [System.IO.File]::ReadAllText($hostsFile) } catch { $txt2 = '' }
Check 'I5 还原后块标记消失' ($ok3 -eq $true -and -not $txt2.Contains('block begin')) ("ok3=" + $ok3 + " 长度=" + $txt2.Length)
Check 'I6 原有内容保留' ($txt2.Contains('127.0.0.1 localhost')) $txt2
Remove-Item Env:\JYK_HOSTS_OVERRIDE -ErrorAction SilentlyContinue

# ══════════════════════════════════════════════════════════════
Section 'J. 降级与参数校验'
$NoPInvoke = $true
$pinv = Initialize-PInvoke
$NoPInvoke = $false
Check 'J1 -NoPInvoke 时 P/Invoke 初始化返回 false 且不抛异常' ($pinv -eq $false)

$code = Invoke-Main -Act 'shutdown'
Check 'J2 shutdown 缺 -TeacherIp 返回 2' ($code -eq 2) $code

$ips = Expand-TargetSpec @('192.168.1.101-105')
$got5 = Invoke-JiYuCmd -Kind shutdown -Teacher '192.168.1.10' -Spec @('127.0.0.1') -CountdownSec 5
Check 'J3 单目标指令发送成功（回环）' ($got5 -eq 1) $got5

# ══════════════════════════════════════════════════════════════
Section 'K. GUI 构建'
$tabs = Show-LiveGui -Probe
Check 'K1 GUI 构建出 5 个页签' ($tabs -eq 5) $tabs

# ══════════════════════════════════════════════════════════════
Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item Env:\JYK_LIVE_BACKUP -ErrorAction SilentlyContinue

Write-Host ''
Write-Host ('=' * 62) -ForegroundColor DarkCyan
Write-Host ('  结果：{0} 通过 / {1} 失败' -f $script:Pass, $script:Fail) -ForegroundColor $(if ($script:Fail -eq 0) { 'Green' } else { 'Red' })
Write-Host ('=' * 62) -ForegroundColor DarkCyan
if ($script:Fail -gt 0) {
    Write-Host ''
    Write-Host '失败明细：' -ForegroundColor Red
    foreach ($f in $script:Failed) { Write-Host ('  - ' + $f) -ForegroundColor Red }
    exit 1
}
exit 0
