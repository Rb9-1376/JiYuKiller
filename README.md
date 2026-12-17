# JiYuKiller 机房工具箱

> **v3.3.0 · 测试版（Beta）** · 作者 **Rb9-1376**
> 一体化机房反控制 + 局域网批量管理工具，覆盖 **极域电子教室 / 机房管理助手 / 传奇电子教室 / 联想智能云教室** 四款教学管理软件。

<p align="center">
  <img src="docs/img/tab0.png" width="820" alt="JiYuKiller 主界面">
</p>

---

## ⚠ 免责声明（请先读）

> 本软件仅供 **学习交流 / 技术研究 / 网络安全教学 / 自有设备运维自检** 使用。
> **严禁** 用于入侵、控制、干扰他人电脑与网络，严禁用于考试作弊、牟利、报复或任何违法用途。
> 未经授权侵入、干扰他人计算机信息系统，可能触犯《中华人民共和国刑法》第二百八十五、二百八十六、二百八十六条之一及《网络安全法》第二十七条。
> 本软件按「现状」提供，不提供任何担保，使用后果由使用者自负。详见 [LICENSE](LICENSE)。

首次启动会强制弹出免责声明，勾选确认后才能进入主界面；⑬ 关于页可随时重看全文。

---

## 目录

- [1. 项目简介](#1-项目简介)
- [2. 功能总览（13 个页签）](#2-功能总览13-个页签)
- [3. 覆盖的四款软件](#3-覆盖的四款软件)
- [4. 快速开始](#4-快速开始)
- [5. 三种典型用法](#5-三种典型用法)
- [6. 技术架构](#6-技术架构)
- [7. 逆向成果](#7-逆向成果)
- [8. 从源码构建](#8-从源码构建)
- [9. VSCode 调试](#9-vscode-调试)
- [10. 测试与验证](#10-测试与验证)
- [11. 已知限制](#11-已知限制)
- [12. 目录结构](#12-目录结构)
- [13. 版权与许可](#13-版权与许可)

---

## 1. 项目简介

机房里的教学管理软件（极域、机房助手、传奇、联想云教室）本质上是一套**没有认证的局域网控制协议**：
教师端靠 UDP 广播/组播发现学生机，学生机收到指令就执行——不校验来源、不签名、不加密。

JiYuKiller 就是把这套协议**完整逆向并重新实现**，把"被控制"变成"可控"，同时提供一套干净的自研远控作为替代方案：

| 方向 | 说明 |
|---|---|
| **反控制** | 杀掉/托管极域进程、窗口化全屏广播、挂起成"幽灵学生机"（教师端看你在线，但控制不了你）、解除键鼠/进程驱动钩子 |
| **密码恢复** | 极域卸载密码与 Knock 口令（12 个版本族）、机房助手临时密码（5 个版本区间）、助手用户密码、联想云教室控制台密码、传奇口令探测 |
| **局域网管控** | ARP+ICMP 扫描、教师机自动识别、伪造教师端批量下发指令（关机/重启/锁屏/黑屏/弹窗/执行命令/发文件/屏幕监控） |
| **自研远控** | agent + 控制台 TCP/JSON 协议，功能对标极域：截屏、实时看屏、键鼠控制、文件双向、限速断网、进程管理 |
| **攻击面研究** | 教师机 2016 堆溢出盲打 RCE、4806 媒体服务预认证文件上传、静默关机（伪造教师源 IP）、SMB 弱口令批量控制、DHCP/PXE 劫持 |

**一句话**：把机房里那套"教师能控学生、学生不能反抗"的单向控制，变成双向可见、可控、可审计。

---

## 2. 功能总览（13 个页签）

| # | 页签 | 核心能力 |
|---|---|---|
| ① | **本机防御** | 目标进程一览、一键解除（杀进程 + 清自启动）、看门狗守护（每 2 秒循环击杀）、hosts 屏蔽/还原、自启动项备份与还原、SCLTK 一键系统恢复（清 IFEO、恢复策略、开 USB）、**进阶解除 12 项**（逐线程强杀零保护进程 / 挂起恢复 / 卸注入 hook / 解除 TDNetFilter 限网 / 软解禁 U 盘 / 本窗口防截屏 / 解 TDKeybd 键鼠锁 / 开关远程桌面 / 隐身桌面与逃回 / 杀助手随机名进程） |
| ② | **密码破解** | 四个子页：极域（分版本读卸载密码 + Knock 口令）、机房小助手（临时密码 5 个版本区间 / 反解 / 月度表 / 重置用户密码）、传奇（注册表+配置+二进制口令探测与解码评分）、联想（读控制台密文、读管理员名、生成新密文） |
| ③ | **局域网扫描** | 前三段自动填充 + 末段自定义范围、ARP/ICMP/UDP 三路探测、实时出结果、停止即时生效、教师机/学生机标记、导出 CSV、WOL 唤醒、SMB 弱口令扫描/远程关机/投放 Agent、被动侦听教师机（OONC 组播） |
| ④ | **极域·控制台** | 伪装教师 IP、启动假教师端（4705/5512）、抢教师身份心跳洪泛、学生花名册（计算机名/用户/OS/MAC/CPU/内存）、关机/重启/锁屏/解锁/黑屏/恢复/弹消息/执行命令/开屏幕监控/关闭应用/退出学生端、窗口与进程列表、杀进程、关窗口、被动嗅探教师机、**静默关机（伪造教师源 IP）** |
| ⑤ | **极域·增强** | 分版本读取极域密码、**容器式窗口化**（自建容器 + SetParent，画面自动跟随；500ms 守护自动补包裹，老师换广播模式也不掉）、紧急热键 Ctrl+Shift+F11/F12、输入劫持（500ms 自愈重挂）、被动侦听、**挂起模式（幽灵学生机）** |
| ⑥ | **机房小助手** | 按版本区间生成当日临时密码、用本机计算机名计算、重置助手用户密码、清理注册表残留、列出注册表关键键、还原自启动 |
| ⑦ | **传奇/Mythland** | Mythland 控制面（9001 端口）：agent 花名册、执行命令、广播、打开网址、杀进程、断网/恢复、实时看屏、文件上传下载、清日志 |
| ⑧ | **教师机渗透** | 2016 教师端堆溢出盲打 RCE（4705 端口，三阶段时序）、2021 模式（4988 端口）、4806 媒体服务预认证文件上传/下载 |
| ⑨ | **联想/传奇/助手** | 联想云教室密码重置（RSA-2048-OAEP，离线用学生机公钥加密）、助手密码重置与残留清理、SCLTK 系统恢复三件套、四软件指纹清单 |
| ⑩ | **打击/后门** | 伪造教师 IP 的关机/重启/蓝屏/伪造消息、osk.exe 锁屏后门（替换系统辅助工具为 cmd）、防火墙脱控/恢复、HTTP 文件服务器、**DHCP/PXE 劫持**（伪造 DHCP 应答 + TFTP 引导 + PXE 骨架生成） |
| ⑪ | **我的 Agent** | 自研控制面（默认 9451）：上线列表、关机/重启/锁屏/弹消息/执行命令/杀进程/截屏/实时看屏（4 fps 推流）/发文件/收文件/限速/断网/键鼠控制 |
| ⑫ | **工具箱** | 目标进程清单、点名杀进程、本机网卡、ARP 解析、WOL、刷新 DNS、极域实验室（发包测试）、PXE 骨架生成 |
| ⑬ | **关于** | 版本信息、四软件覆盖说明、**打开详细帮助（图文手册）**、**查看免责声明** |

底部常驻状态栏（2 秒刷新）：极域 / 机房助手 / 传奇 是否在运行、窗口化守护开关、扫描状态。
关闭窗口最小化到**托盘**常驻，双击托盘图标恢复。

---

## 3. 覆盖的四款软件

### 极域电子教室（Mythware e-Learning Class）
- **版本谱系**：V4.0(2007) / 2009 / 2012 / 2015 / 2016 / 2020 / 2021 / 2022 标准版 / ClassHub
- **覆盖功能**：UDP 4705 控制信令（DMOC/COMD）、5512 消息通道（MESS/NANC/OONC/ANNO）、TCP 4806 UMSP 屏幕流（TKPC/HJRF/HHRF）、TCP 7001/7003 屏幕与键鼠、组播 224.50.50.42、分版本注册表路径、卸载密码 + Knock 口令、教师端 2016/2021 漏洞、挂起模式、窗口化广播
- **逆向依据**：11 个开源项目 + Mythland 5 个可执行文件 + dademain.exe 脱壳

### 机房管理助手（jfglzs）
- **版本谱系**：v5.x / v7.x / v10.1 / v11.0 / v11.06(250921) / v11.06(250926) / v12.x / v12.99 / v13.03 / v13.5 / v13.12
- **覆盖功能**：临时密码 5 个算法区间（100% 复刻并自检验证）、用户密码 DES 密文链（纯 C# 单 DES 实现）、注册表残留清理、自启动项还原
- **算法样例**（2026-12-05 自检）：v0=`82956912` v1=`82956923` v2=`1602381` v3=`6071515` v4(A=65)=`113442`

### 传奇电子教室（Legend e-Class）
- **版本谱系**：8.x–9.86 / 10.x–10.81 / 11.x–11.12 / 12.x–12.08 / 13.x–13.56 / 13.98 / 15.99A / 16.19 / V1661 无线版
- **覆盖功能**：口令探测（注册表递归、SECService 服务路径、安装目录、配置文件、二进制字符串）、多编码解码评分（明文/Base64/Hex/Knock/XOR）、进程与服务指纹
- **状态**：公开资料极少，本版为**指纹级**覆盖，协议层仍在研究中（Beta 已知限制）

### 联想智能云教室（Lenovo 联想云教室）
- **版本谱系**：2016 前身 / V1.0(2018) / 1.1 / 1.2 / 1.3 / 1.4(1.4.22/23/24) / 1.5
- **覆盖功能**：控制台密码重置（离线用学生机 `wfbspubkey.bin` 的 RSA-2048 公钥做 OAEP-SHA1 加密，输出大写 hex 写入 `wfpwd.bin`）、读管理员用户名（`BSSvrCfg.ini` 的 `MagUserName`）、19 个进程 + 4 组服务指纹、SCLTK 系统恢复

---

## 4. 快速开始

### 下载方式（Release 资产，四个单文件 exe）

| 文件 | 形态 | 适用系统 | 说明 |
|---|---|---|---|
| `JiYuKiller-3.3.0-setup-x64.exe` | **安装程序（推荐）** | 64 位 Windows | 双击 → 选目录 → 创建快捷方式 → 写入卸载项，可从「应用和功能」卸载 |
| `JiYuKiller-3.3.0-setup-x86.exe` | 安装程序 | 32 位 Windows | 同上，装到 `Program Files (x86)` |
| `JiYuKiller-3.3.0-portable-x64.exe` | **单文件免安装** | 64 位 Windows | 双击即用，首次运行自解压到 `%LOCALAPPDATA%\JiYuKiller`，不写注册表 |
| `JiYuKiller-3.3.0-portable-x86.exe` | 单文件免安装 | 32 位 Windows | 同上 |

四个 exe 都是**单文件**：主程序 + Agent + 命令行 Host 全部内嵌在一个 exe 里（约 2 MB），不需要解压目录。

<p align="center"><img src="docs/img/icon.png" width="96" alt="JiYuKiller"></p>

安装程序静默安装（批量部署用）：

```powershell
JiYuKiller-3.3.0-setup-x64.exe --silent        # 默认装到 Program Files\JiYuKiller
JiYuKiller-3.3.0-setup-x64.exe --uninstall     # 静默卸载
```

> x86 版只是引导器本身按 32 位编译（用于 32 位系统启动）。真正的 .NET 程序是 AnyCPU，由系统按位数自动选择 x64/x86 运行时。

### 环境要求
- Windows 10 / 11（x64 / x86 均可，按系统位数选包）
- **.NET 10 Desktop Runtime**（框架依赖发布，目标机必须安装）
  ```powershell
  winget install Microsoft.DotNet.DesktopRuntime.10
  ```
- 需要**以管理员身份运行**（原始套接字伪造源 IP、绑定 4705/67/69 等端口、杀受保护进程、写 HKLM）

### 运行

```
安装版：双击快捷方式「JiYuKiller」        ← 首次会请求管理员权限
免安装版：双击 JiYuKiller-...-portable-x64.exe
```

### ⚠ 如果你的机房电脑开着「S 模式」

S 模式（Pro in S mode）是 CI/WDAC 策略，只允许 Microsoft Store 的应用执行——**安装包、agent、Host、甚至 .NET 运行时安装包全都会被内核拦下**（提示"此应用无法在你的电脑上运行"），而官方退出通道依赖 Microsoft Store，精简版/老版本系统上经常彻底走不通。

`tools\s-mode\` 提供了替代方案：用系统自带 PowerShell 改策略 → 重启 → 自动装软件并启动。

```bat
ExitSMode-AndRun.bat -DryRun        :: 先体检（只读，不改任何东西）
ExitSMode-AndRun.bat                :: 解除 S 模式（自动提权，改完询问是否重启）
ExitSMode-AndRun.bat -PostReboot    :: 重启后：验证 + 装软件 + 启动
ExitSMode-AndRun.bat -Rollback      :: 恢复 S 模式
```

- 全部改动可逆：策略文件只改名（`*.jykbak`）不删除，改动前自动备份到 `%ProgramData%\JiYuKiller\sbackup\`
- 自动化测试 50 项全绿：`powershell -ExecutionPolicy Bypass -File tools\s-mode\Test-ExitSMode.ps1`
- 原理、机房批量做法、还原卡注意事项、常见报错见 **[docs/S模式退出与强制运行.md](docs/S模式退出与强制运行.md)**

> 精简版系统常常没有 .NET 10 Desktop Runtime，退出 S 模式后仍需先装运行库（离线机房请把 `windowsdesktop-runtime-10.0.x-win-x64.exe` 一起拷过去）。

### ⚡ 机房有还原卡 / 一重启就回滚？用免 exe・免重启的即时版

改策略 + 重启在机房往往白干（还原卡一回滚就没了）。`tools\s-mode\JiYuKiller-Live.ps1` 是**纯 PowerShell** 的即时版：不落地 exe、不改系统、不重启，双击就跑。

```bat
JiYuKiller-Live.bat                          :: 双击即用（自动提权，5 页签图形界面）
JiYuKiller-Live.bat -Action env              :: 只体检，不改任何东西
JiYuKiller-Live.bat -Action defense -DryRun  :: 预演本机防御（杀进程/清自启动/窗口化）
JiYuKiller-Live.bat -Action pwd              :: 机房小助手临时密码 + 极域口令
JiYuKiller-Live.bat -Action scan             :: 扫局域网，列出在线机器
JiYuKiller-Live.bat -Action shutdown -TeacherIp 192.168.1.10 -Targets 192.168.1.101-160
```

- 覆盖：本机防御（杀极域/助手/传奇/联想 + 清自启动 + 全屏窗口化 + hosts）、密码（五种临时密码 / 卸载 / Knock）、扫描、极域指令（关机/重启/消息/远程运行/黑屏）、图形界面 5 页签
- **S 模式的机器什么都不用装**：在你自己那台普通电脑上跑 `scan` + `shutdown`，一次操作整个机房（详见文档第 4 节）
- S 模式会把 PowerShell 压到 `ConstrainedLanguage` 时，脚本会主动识别并如实提示，只保留 `env/defense/pwd`
- 自动化测试 **103 项全绿**：`powershell -ExecutionPolicy Bypass -File tools\s-mode\Test-JiYuKiller-Live.ps1`
- 原理、三种部署方式、参数表、已知边界见 **[docs/S模式即时可用-无重启方案.md](docs/S模式即时可用-无重启方案.md)**

源码目录下的产物（开发调试用）：

```
release\JiYuKiller.App\JiYuKiller.App.exe    ← 主程序（需管理员）
release\JiYuKiller.Agent\agent.exe           ← 被控端（可选）
release\JiYuKiller.Host\JiYuKiller.Host.exe  ← 命令行（可选）
```

启动顺序：**免责声明** → 勾选同意 → 主界面（自动执行窗口化守护 + 状态栏上线）→ 托盘常驻。

### 一分钟上手
1. ① 本机防御 → **一键解除**（杀极域进程 + 清自启动）
2. ⑤ 极域·增强 → 勾 **注册紧急热键** → 上课广播时按 Ctrl+Shift+F11 把全屏广播变窗口
3. ③ 局域网扫描 → 填网段 → **扫描** → 教师机自动标 ★
4. ④ 极域·控制台 → 填入教师 IP → **启动假教师端** → 学生机自动上线 → 批量关机/弹窗/执行命令

---

## 5. 三种典型用法

### 场景 A：我自己的机器，不想被机房软件管控
```
① 一键解除 + 看门狗        → 进程级脱控
⑤ 窗口化广播 + 紧急热键     → 广播/锁屏变普通窗口
⑤ 挂起模式（幽灵学生机）    → 教师端显示在线但控制不了
② 密码破解 → 极域 → 读卸载密码 → 正常卸载极域
```

### 场景 B：机房管理员批量运维（自有设备）
```
③ 扫描网段 → 标记教师机/学生机
④ 假教师端 → 批量关机/重启/弹通知/执行命令/看屏幕
⑪ 投放 agent → 在 ⑪ 页统一管控（文件分发、限速、远程桌面）
```

### 场景 C：拿到教师机上的失窃口令 / 密码恢复
```
② 密码破解 → 极域：选版本 → 一键读取（卸载密码 + Knock）
② 密码破解 → 助手：选版本区间 → 计算临时密码
② 密码破解 → 联想：自动定位 wfbspubkey.bin → 生成新密文
```

---

## 6. 技术架构

```
JiYuKiller.sln
├── JiYuKiller.Core     ← 全部协议与能力（类库，net10.0-windows）
│   ├── Protocol/       JiYuPacket.cs        极域包构造/解析（DMOC/COMD/MESS/MCMD/NANC/OONC）
│   ├── JiYu/           FakeTeacherServer    假教师端（4705+5512，双路 Receive）
│   │                   JiYuScreenStream     UMSP 屏幕流客户端（4806，分片重组）
│   │                   JiYuMediaServer      UMSP 媒体服务端（把 JPEG 推成极域格式）
│   │                   JiYuGhostStudent     挂起模式（幽灵学生机）
│   │                   TeacherVuln          2016/2021 教师端 RCE + MediaFs 文件通道
│   │                   SilentAttack         静默关机（伪造教师源 IP）
│   ├── Agent/          AgentServer/AgtClient 自研远控（TCP + JSON，9451）
│   ├── Mythland/       MythlandProtocol/Server 传奇/Mythland 控制面（9001）
│   ├── Crypto/         Jfglzs / PasswordCipher / PureDes / JiYuVersions
│   │                   PasswordReader / LegendPassword / LenovoPwd
│   ├── Defense/        ProcessDefender / BroadcastWindow / InputHijack
│   │                   HotkeyHost / HostsBlocker / AssistantPwdReset / OsSettingsRepair
│   ├── Net/            LanScanner / UdpRaw / MagicPacket / SmbPwn
│   │                   DhcpSpoofer / TftpServer / PxePayloads / TeacherSniffer
│   ├── Attack/         DademainTools（打击/后门/防火墙/HTTP 文件服务器）
│   └── Docs/           MarkdownRenderer（零依赖 Markdown → HTML）
├── JiYuKiller.App      ← WinForms 主程序（13 页签 + 托盘 + 状态栏 + 图文帮助）
├── JiYuKiller.Agent    ← 被控端 exe（无界面，-server ip:port）
├── JiYuKiller.Host     ← 命令行工具（40+ 命令，含 sim-teacher 模拟联调）
└── JiYuKiller.Tests    ← 自检套件（73 项断言，含 3 组回环集成测试）
```

**技术选型**：C# / .NET 10 / WinForms。理由：Windows 原生能力最强（注册表、进程、原始套接字、P/Invoke、窗口 API），且能直接编译进单个自包含目录。

**零第三方依赖**：不用 scapy 式的抓包库（手写 Raw Socket + 自定义 IP/UDP 头）、不用 BCrypt 的 RSA（手写 SPKI DER 解析）、不用 TripleDES（手写单 DES 表驱动实现，因为 .NET 拒绝弱密钥）。

---

## 7. 逆向成果

全部逆向报告在 [docs/analysis](docs/analysis)，均为逐字节对照真实文件得出：

| 报告 | 内容 |
|---|---|
| [01-repos-a](docs/analysis/01-repos-a.md) | JiYuTrainer / Jiyu_udp_attack / MythwareToolkit / NoTopDomain 四仓库 |
| [02-repos-b](docs/analysis/02-repos-b.md) | Hack-StudentMain / TopDomain-Password-Reader / FuckMythware / JiYuKiller |
| [03-repos-c-mythland-doc](docs/analysis/03-repos-c-mythland-doc.md) | **协议圣经**：MythKit / 教师端模拟器 / 2016 漏洞 / Mythland |
| [04-dademain-re](docs/analysis/04-dademain-re.md) | dademain.exe 脱壳（改造版 UPX + LZMA）、20 个工具清单 |
| [05-mythland-re](docs/analysis/05-mythland-re.md) | Mythland 5 个 exe 反编译（.NET 单文件 / Go agent / PyInstaller） |
| [06-lenovo-legend](docs/analysis/06-lenovo-legend.md) | 联想云教室 RSA 密码链、SCLTK 恢复清单、传奇指纹 |
| [07-lenovo-defender-integration](docs/analysis/07-lenovo-defender-integration.md) | 联想/传奇/助手进程与服务全清单 |
| [08-jiyu-packet-add](docs/analysis/08-jiyu-packet-add.md) | MESS 子类型 6/7（窗口/进程列表）、杀进程请求布局 |
| [09-teacher-vuln](docs/analysis/09-teacher-vuln.md) | 教师端堆溢出三阶段时序与偏移 |
| [10-dademain-tools](docs/analysis/10-dademain-tools.md) | 二次脱包提取的 4 个 DMOC 模板 |
| [11-legend-binary-strings](docs/analysis/11-legend-binary-strings.md) | 传奇二进制字符串与口令线索 |

**几个关键结论**
- 极域卸载密码是注册表明文：`HKLM\SOFTWARE\TopDomain\e-Learning Class Standard\1.00\UninstallPasswd`，值为 `"Passwd" + 密码`
- 极域 UDP 4705 **完全无鉴权**：只要源 IP 是教师机，学生机就执行关机/黑屏/执行命令
- UMSP 屏幕流帧格式：外层 12B `[seq][TKPC][len]`，内层 12B `[frameId][total][index]` 后**直接**跟 `HJRF` 魔数（没有独立 codec 字段）
- 机房助手临时密码 5 个区间：`'8'+str(16*(y*91+m*13+d*57))` / `+11` / `y*789+m*123+d*456+111` / 其八进制 / 七进制 `m*159+d*357+A*258`
- 联想控制台密码：用学生机上的 `wfbspubkey.bin`（SPKI DER 294B）做 RSA-2048-OAEP-SHA1，输出大写 hex 覆盖 `wfpwd.bin`

---

## 8. 从源码构建

### 前置
- .NET SDK 10（本仓库用 `10.0.100-rc.1` 验证；正式版 10.x 亦可）
- Windows 10/11

### 命令
```powershell
# 单个项目（推荐，sln 在某些环境下 restore 会静默失败）
dotnet build src\JiYuKiller.App\JiYuKiller.App.csproj -c Debug -v q
dotnet build src\JiYuKiller.Host\JiYuKiller.Host.csproj -c Debug -v q
dotnet build src\JiYuKiller.Agent\JiYuKiller.Agent.csproj -c Debug -v q

# 发布（框架依赖，目标机需 .NET 10 Desktop Runtime）
dotnet publish src\JiYuKiller.App\JiYuKiller.App.csproj   -c Release -o release\JiYuKiller.App
dotnet publish src\JiYuKiller.Agent\JiYuKiller.Agent.csproj -c Release -o release\JiYuKiller.Agent
dotnet publish src\JiYuKiller.Host\JiYuKiller.Host.csproj  -c Release -o release\JiYuKiller.Host

# 打 zip（tools\package-release.ps1）
powershell -ExecutionPolicy Bypass -File tools\package-release.ps1
```

> **注意**：本仓库的 `src/NuGet.Config` 已 `<clear/>` 包源（离线可 restore）。若你需要从 nuget.org 拉包，请自行添加源。

---

## 9. VSCode 调试

用 VSCode 打开**仓库根目录**（不要打开 `src`），F5 直接选配置：

| 配置 | 作用 |
|---|---|
| ① 调试主程序 JiYuKiller.App (GUI) | 正常调试界面，断点打在 `MainForm.*.cs` |
| ② 跑全量自检 (102 项) | 集成终端看输出，`== 结果: 102 通过 / 0 失败 ==` |
| ③ 调试命令行 Host | 默认参数 `jfglzs`，可在 `args` 里换命令 |
| ④ 调试被控端 agent | 连 `127.0.0.1:9451` |
| ⑤ 模拟局域网联调 | `sim-teacher`：假教师端 + 3 台虚拟学生机 |
| 复合：双端联调 | agent + 主程序一起起，测 ⑪ 页全流程 |

任务（Ctrl+Shift+B）：`build` / `build-all` / `build-tests` / `build-host` / `build-agent` / `run-tests` / `publish` / `package`。

详细断点位置表见 [docs/VSCode调试.md](docs/VSCode调试.md)。

### 常用命令行（JiYuKiller.Host.exe）
```powershell
JiYuKiller.Host.exe jfglzs                       # 算今日机房助手临时密码
JiYuKiller.Host.exe uninstall-passwd             # 读极域卸载密码
JiYuKiller.Host.exe scan 192.168.1.0             # 扫网段
JiYuKiller.Host.exe jiyu 192.168.1.100 shutdown  # 伪教师发包关机
JiYuKiller.Host.exe silent-kill 192.168.1.1 192.168.1.101  # 静默关机（伪造源 IP）
JiYuKiller.Host.exe smb-scan 192.168.1.101       # SMB 弱口令扫描
JiYuKiller.Host.exe sim-teacher                  # 5 项模拟联调
JiYuKiller.Host.exe ghost-test                   # 挂起模式 3 项自检
JiYuKiller.Host.exe pxe-test                     # DHCP/PXE 9 项自检
```

---

## 10. 测试与验证

```
== 结果: 102 通过 / 0 失败 ==
```

16 组共 102 项断言，全部为可复现的自动化测试（`JiYuKiller.Tests`）：

| 组 | 覆盖 | 数量 |
|---|---|---|
| 1 | 机房助手临时密码 5 个区间 + 自检向量 | 6 |
| 2 | 用户密码 DES 密文链 | 3 |
| 3 | 极域包构造/解析（DMOC/COMD/MESS/MCMD/杀进程） | 22 |
| 4-9 | Knock 解码、假教师端回环、Agent 端到端、Mythland 回环 | 20 |
| 10-14 | 版本区间、SMB、静默关机、PXE/DHCP/TFTP 回环 | 15 |
| 15 | 进程级操作 / 策略解禁 / 助手随机名 / 窗口化 / 局域网扫描 MAC 过滤 / SMB 编码 / TeacherIp 兜底 | 30 |
| 16 | 集成联调（sim-teacher / ghost-test / pxe-test 复用） | 7 |

详细记录见 [docs/测试报告-v2.1.md](docs/测试报告-v2.1.md)（含 v2.2–v2.9 各版缺陷修复表）。

**协议层实证**（截图在 `docs/img/`）：
- `prove-A-agent-screen.png`：自研 Agent 通道拉取的被控端真实桌面
- `prove-B-jiyu-umsp-screen.png`：按极域 UMSP 格式推流，客户端解码上屏

---

## 11. 已知限制

1. **测试版**：v3.3.0，接口与界面仍可能变动。
2. **真实软件包无法离线获取**：极域/联想/助手的官方安装包在本环境下载不到，因此真机对打未做完整回归；协议实现以 11 个开源仓库 + 5 个真实可执行文件反编译为依据，并用回环/模拟环境验证。
3. **传奇电子教室**：仅指纹级覆盖，协议层未完整逆向（公开资料几乎为零）。
4. **教师机不能纯网络关机**：教师端不监听学生侧指令，只能走 ⑧ 教师端 RCE / 4806 预认证写文件 / ⑨ SMB 弱口令三条路。
5. **蓝屏打击**：有风险的实现（结束 csrss）已从默认路径移除，仅保留确认对话框后执行。
6. **原始套接字伪造源 IP 需管理员**，且部分网卡驱动会丢弃伪造包。
7. **sln 构建**：在受限环境（沙箱/无共享编译服务）下 `dotnet build *.sln` 可能静默失败，请逐个项目构建。

---

## 12. 目录结构

```
JiYuKiller/
├── src/
│   ├── JiYuKiller.Core/      协议与能力核心库
│   ├── JiYuKiller.App/       WinForms 主程序（13 页签）
│   ├── JiYuKiller.Agent/     被控端
│   ├── JiYuKiller.Host/      命令行工具
│   ├── JiYuKiller.Tests/     自检套件（73 项）
│   ├── Directory.Build.props 统一版本与编译选项
│   └── NuGet.Config          离线包源配置
├── release/                  发布产物（App / Agent / Host + zip）
├── docs/
│   ├── 使用手册-图文版.md     图文教程（程序内「详细帮助」用的就是它）
│   ├── VSCode调试.md         调试与断点指南
│   ├── 测试报告-v2.1.md      全部测试记录与缺陷修复表
│   ├── 发布到GitHub.md       用 VSCode 发布本项目的完整步骤
│   ├── analysis/             11 份逆向分析报告
│   └── img/                  13 张界面截图 + 2 张实证截图
├── tools/                    Python 探针 + 打包脚本
├── .vscode/                  launch / tasks / settings / extensions
├── LICENSE                   非商业许可协议
└── README.md
```

> `_src/`（第三方仓库 clone、安装包）、`installers/`（传奇各版本安装盘）体积过大（>500 MB），已在 `.gitignore` 排除，仅本地保留。

---

## 13. 版权与许可

**版权所有 © 2026 Rb9-1376，保留所有权利。**

- 许可类型：**非商业许可**（详见 [LICENSE](LICENSE)）——允许学习、研究、教学、自有设备运维与修改源码；**禁止**商业销售、付费分发、代做代装，**禁止**删除作者署名与版权标识。
- 转载、二次开发或集成到其他项目时，须保留完整署名与本协议，并注明「基于 JiYuKiller（作者 Rb9-1376）」。
- 第三方开源项目（JiYuTrainer、Jiyu_udp_attack、MythwareToolkit、MythKit、MythwareTeacherVuln-2016 等）版权归各自作者所有，按其原许可证使用；本仓库不包含其代码副本。

作者：**Rb9-1376** · 邮箱：1709854716@qq.com

---

<p align="center"><sub>JiYuKiller v3.3.0 · 测试版 · 仅供学习交流与技术研究</sub></p>

---

## 14. 更新日志

### v3.3.0（2026-12-17）· 真机实战回灌

- **Knock 学生端口令解密修复**：真机实测 `Knock1`（112 字节）原先解出乱码，根因是双密钥各作用在一个双字；正确算法是两把密钥（`0x50434C45` / `0x454C4350`，等效 XOR `0x150F0F15`）连续作用于**同一个** 4 字节双字、步进 4。补 `e-Learning Class\Student` 等注册表路径；真机解出 `123456`，口令轮换后新值解出 `snfjzx`，验证算法与动态口令
- **伪造消息空教师 IP 崩溃**：`FakeTeacherServer.TeacherIp` 未配置时抛 `FormatException` → 自动兜底本机 IPv4，`BulkMessage` 改用 `TeacherIp`
- **局域网扫描三处失真**：① `SendARP` 对 192.168.110.224–239 返回组播 MAC `01-00-5E-…` 被当存活 → 过滤组播/广播/全零 MAC；② 本机被 `localIps.Contains` 跳过不出现在结果 → 本机带 MAC 入列；③ 反查主机名带 `.localdomain` 后缀 → 只留首段。真机复测：4 台在线（网关/未知主机/教师机 DESKTOP-67BJ5VG/本机 STUDENT），无幽灵条目
- **SMB 弱口令扫描假阴性**：.NET 10 默认不带 GBK(936)，`SmbPwn.Run` 取编码抛异常被吞 → 27 个口令 48ms「未命中」。新增模块初始化注册 `CodePagesEncodingProvider`；真机复测真正执行 `net use`（27 口令 3678ms），结果未命中（如实报告）
- **真机渗透/远控实测**：4806 预认证读教师机 `C:\Windows\win.ini` 92 字节成功；教师机盲打 RCE `teacher-vuln 192.168.110.140 calc 80` 命中，教师机会话 1 弹出 10 个 `calc.exe`，`TeacherMain` 未崩溃（随后已清理）；Agent 在交互会话 1 演示截屏 19,423 B、屏幕流 2fps×3.2s 收到 6 帧（会话 0 服务方式因 Windows 会话隔离无法截屏，属系统限制）
- **测试与脚本**：主程序自检 89 → **102 项**全绿；S 模式即时脚本同步 Knock 修复并升到 3.3.0，自检 **103 项**全绿

### v3.2.0（2026-12-11）

- **容器式窗口化重写**：改为「自建容器 + `SetParent`」零侵入方案（`WS_POPUP` → `WS_CHILD`），画面随容器尺寸自动跟随；守护周期 500ms 自动补包裹；自测 `--prove-windowize` **9/9**
- **键鼠钩子自愈**：`WH_KEYBOARD_LL` 每 500ms 卸载重挂，带 Block/Allow 双态，不再被极域一次性卸掉
- **进程级解除 12 项**：逐线程强杀（对抗零保护）、`NtSuspendProcess` 挂起/恢复、卸载注入 hook、解除 `TDNetFilter` 限网、`TDFileFilterPort` 软解禁 U 盘、`TDKeybd` 键鼠锁、`SetWindowDisplayAffinity(0x11)` 防截屏、开关远程桌面、隐身桌面（自建 `CreateDesktop` + 30s 看门狗）、杀助手随机名进程
- **策略解禁**：工具箱同款 10 项（CMD/注册表/任务管理器/锁定工作站/运行/限制软件/注销/关机按钮 + 2 个 IFEO debugger）
- 自检从 73 项扩到 **89 项**（新增进程级/策略/助手随机名/宏展开）
