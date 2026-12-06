# JiYuKiller — VSCode 调试指南

> 环境：Windows 10/11，.NET 10 SDK（10.0.100-rc.1 或更新），VSCode + C# 扩展。
> 本仓库已内置 `.vscode/launch.json` 与 `.vscode/tasks.json`，开箱即 F5。

## 1. 前置环境

| 项目 | 要求 | 备注 |
|---|---|---|
| VSCode | 最新稳定版 | https://code.visualstudio.com |
| C# 扩展 | ms-dotnettools.csharp（或 C# Dev Kit） | 扩展面板搜 "C#" 安装 |
| .NET SDK | 10.0（含 Desktop Runtime） | `dotnet --version` 验证；https://dotnet.microsoft.com/download |
| Git | 任意版本 | 仅在改源码需要 |

验证环境（PowerShell）：
```powershell
dotnet --version        # 应输出 10.0.xxx
dotnet --list-sdks      # 应包含 10.0
dotnet --list-runtimes  # 应包含 Microsoft.WindowsDesktop.App 10.x
```

## 2. 打开工作区

```
File → Open Folder → 选择  src  目录（含 JiYuKiller.sln）
```

首次打开后 C# 扩展会自动 OmniSharp 加载 5 个项目（App/Core/Tests/Agent/Host）。左下角出现火焰图标即就绪。

## 3. 四种调试方式（F5 即可，已配置好）

| 配置名 | 作用 | 说明 |
|---|---|---|
| 调试 JiYuKiller.App (主程序 GUI) | 图形主界面十页签 | 断点打在 MainForm*.cs / JiYu*.cs / Agent*.cs / Mythland*.cs / TeacherVuln.cs / DademainTools.cs 都能命中 |
| 调试 JiYuKiller.Tests (全量自检) | 51 项自动化测试 | 包括 jfglzs 密码算法、极域包构造/MESS 布局、Knock 解密、假教师端 loopback、Agent 端到端、Mythland 控制面 loopback |
| 调试 JiYuKiller.Host (命令行) | 命令行工具 | 可在 launch.json 改 args（如 `["scan"]`、`["jiyu","192.168.1.5","power"]`） |
| 调试 JiYuKiller.Agent (回环被控端) | agent.exe | 默认连 127.0.0.1:9451；改 args 换成 `-server 教师机IP:9451` |

**双端联调（重点）**：Run and Debug 面板顶部选 **"双端联调 (Agent + App 主程序)"** → F5。同时起一个回环 Agent（当"学生机"）和主程序 GUI。在主程序 Tab5"我的 Agent"里就能看到 127.0.0.1 上线，然后对它执行关机/命令/截屏/实时看屏/收发文件——两个进程的断点都能停住。

## 4. 断点与监视技巧

1. **打点位置建议**
   - 极域协议构造：`src\JiYuKiller.Core\Protocol\JiYuPacket.cs`（BuildPower/BuildRemoteRun/BuildMessage/BuildComd/ParseStudentInfo/ParseWindowList/BuildKillRequest）
   - 假教师端：`src\JiYuKiller.Core\JiYu\FakeTeacherServer.cs`（Handle/RecvOne/SendCommand/RequestWindows/KillProcess）
   - 屏幕流：`src\JiYuKiller.Core\JiYu\JiYuScreenStream.cs`（ParseBuffer/EmitFragment）
   - 教师机渗透：`src\JiYuKiller.Core\JiYu\TeacherVuln.cs`（BlindExecAsync 三阶段 / MediaFs.UploadAsync/DownloadAsync）
   - Agent 服务端：`src\JiYuKiller.Core\Agent\AgentServer.cs`（AgentSession.RunAsync/CommandAsync）
   - Agent 被控端：`src\JiYuKiller.Core\Agent\AgtClient.cs`（ExecuteAsync/Exec/Screenshot/ScreenStart）
   - Mythland 控制面：`src\JiYuKiller.Core\Mythland\MythlandServer.cs`（MythAgent.Dispatch/RequestAsync）
   - dademain 工具集：`src\JiYuKiller.Core\Attack\DademainTools.cs`（UdpAtk/OskBackdoor/FirewallTools/MiniWeb）
   - 联想密码：`src\JiYuKiller.Core\Crypto\LenovoPwd.cs`（ParseSpkiPublicKey/EncryptToHex/ResetPassword）
   - 密码算法：`src\JiYuKiller.Core\Crypto\Jfglzs.cs` / `PasswordCipher.cs` / `PureDes.cs` / `JiYuPassword.cs`
2. **条件断点**：右键断点 → Edit Breakpoint → 条件如 `cmd.Kind == "screenshot"`。
3. **监视变量**：`cmdId`、`pkt.Length`、`BitConverter.ToUInt32(power, 52)`（看包内容可直接在 Watch 里计算）。
4. **即时窗口**：`JiYuPacket.BuildPower(0x14,"192.168.1.254").Length` 可以即时验算。

## 5. 单测运行（不需要 GUI）

```powershell
cd src
dotnet run --project JiYuKiller.Tests
# 期望输出末尾：== 结果: 51 通过 / 0 失败 ==
```

## 6. 命令行工具速查（JiYuKiller.Host）

```powershell
cd src\JiYuKiller.Host
dotnet run -- jfglzs                          # 机房小助手今日五种临时密码
dotnet run -- uninstall-passwd                # 读极域卸载密码（本机）
dotnet run -- scan                            # 扫描本机网段在线主机
dotnet run -- jiyu 192.168.1.5 power          # 向单台学生机发关机指令
dotnet run -- jiyu 192.168.1.5 msg "下课了"   # 弹消息
dotnet run -- agent-server                    # 启动 Agent 控制面 :9451
dotnet run -- agent-connect 192.168.1.2       # 连到已有控制面执行 info
dotnet run -- lenovo-reset [目录] [密码]      # 联想云教室控制台密码重置（OAEP-SHA1）
dotnet run -- assistant-reset                 # 机房小助手密码重置为 114514
dotnet run -- os-repair                       # SCLTK 系统恢复（IFEO/策略/USB）
dotnet run -- teacher-vuln <ip> [cmd] [次数]  # 教师机盲打 RCE（2016 版堆溢出）
dotnet run -- media-up <ip> <本地> <远程>     # 4806 预认证上传
dotnet run -- media-down <ip> <远程>          # 4806 预认证下载
dotnet run -- demo                            # 回环自演示（全能力演练）
```

## 7. 发布产物

```powershell
cd src
dotnet publish JiYuKiller.App  -c Release -o ..\release\JiYuKiller.App
dotnet publish JiYuKiller.Agent -c Release -o ..\release\JiYuKiller.Agent
dotnet publish JiYuKiller.Host  -c Release -o ..\release\JiYuKiller.Host
```

产物为框架依赖版：目标机器需装 **.NET 10 Desktop Runtime**（
`winget install Microsoft.DotNet.DesktopRuntime.10` 或从微软官网下载桌面运行时）。
目标机器无网络时，用 `dotnet publish` 生成文件夹整体拷贝即可（约 1MB）。
> 说明：本环境离线，无法还原 `Microsoft.WindowsDesktop.App.Runtime.win-x64` 运行时包，
> 故不能生成自包含单文件 exe；联网环境下可追加参数 `-r win-x64 --self-contained true`
> 生成免装运行时的单文件。

## 8. 常见问题

| 现象 | 处理 |
|---|---|
| `dotnet` 不是命令 | 装 .NET 10 SDK 并重启终端 |
| 打开工作区后报 NU1301 找不到包 | 仓库已带 `src\NuGet.Config`（离线源清空），确认没被覆盖 |
| CS1069 / System.Drawing 找不到 | Core 项目必须 `UseWindowsForms=true`，检查 csproj |
| Agent 调试时端口占用 | 改 launch.json 里 Agent 的端口与 App Tab5 的端口一致，或换端口 |
| 断点灰掉（未命中） | 确认左下角工程加载完，且 `justMyCode:false`（已配） |
| GUI 启动即退 | 查看 Debug Console；以管理员身份运行 VSCode（杀进程/改注册表需提权） |
| 连不上 Agent | 防火墙放行 9451 端口（首次运行 Windows 会弹窗，允许即可） |
| 假教师端收不到学生 | 确认与机房同网段；组播 224.50.50.42 需交换机允许；先点"请求学生信息" |
| 教师机渗透无效果 | 仅对 2016 豪华版（2.07.0.13488）有效；2021 版选 4988 端口模式 |

## 9. 目录速览

```
src\
├─ JiYuKiller.sln            解决方案（5 项目）
├─ Directory.Build.props     共享编译设置（关共享编译服务器）
├─ NuGet.Config              离线还原配置
├─ .vscode\                  launch.json / tasks.json（本指南配套）
├─ JiYuKiller.Core\          ★ 核心库（协议/密码/网络/Agent/防御/渗透）
│  ├─ Protocol\JiYuPacket.cs     极域包构造/解析（DMOC/COMD/MESS/MCMD/ANNO/OONC/杀进程）
│  ├─ Net\LanScanner.cs          局域网扫描（ARP/Ping/UDP 探测）
│  ├─ Net\UdpRaw.cs              伪造源 IP 原始套接字发包
│  ├─ JiYu\FakeTeacherServer.cs  假教师端（组播 4705/5512、学生花名册、窗口/进程列表、批量指令）
│  ├─ JiYu\JiYuScreenStream.cs   UMSP 4806 屏幕流（H.264/JPEG 分片重组）
│  ├─ JiYu\TeacherVuln.cs        教师机渗透（堆溢出盲打 RCE + 4806 文件读写）
│  ├─ Mythland\MythlandProtocol.cs  Mythland 信封/23 消息码/21 消息类
│  ├─ Mythland\MythlandServer.cs    Mythland/传奇 agent 控制面（9001）
│  ├─ Attack\DademainTools.cs    UdpAtk 打击集/OskBackdoor/FirewallTools/MiniWeb
│  ├─ Agent\AgentServer.cs       Agent 控制面（9451）
│  ├─ Agent\AgtClient.cs         被控端（关机/命令/截屏/限速/文件/键鼠）
│  ├─ Crypto\Jfglzs.cs           机房小助手临时密码算法
│  ├─ Crypto\PasswordCipher.cs   助手用户密码密文链（DES-CBC）
│  ├─ Crypto\PureDes.cs          纯 C# DES（离线替代）
│  ├─ Crypto\JiYuPassword.cs     极域卸载密码读取（Knock XOR）
│  ├─ Crypto\LenovoPwd.cs        联想云教室密码（RSA-2048 OAEP-SHA1）
│  └─ Defense\                   ProcessDefender/AssistantPwdReset/OsSettingsRepair/HostsBlocker
├─ JiYuKiller.App\            主程序 GUI（十页签）
│  ├─ MainForm.cs              主壳 + Tab1 本机防御 + Tab2 密码 + Tab3 扫描
│  ├─ MainForm.JiYuTab.cs      Tab4 极域控制台（命令/消息/黑屏/窗口/进程/杀进程/监控）
│  ├─ MainForm.AgentTab.cs     Tab5 我的 Agent
│  ├─ MainForm.ToolboxTab.cs   Tab6 工具箱
│  ├─ MainForm.MythTab.cs      Tab7 传奇/Mythland 控制面
│  ├─ MainForm.TeacherVulnTab.cs  Tab8 教师机渗透
│  ├─ MainForm.LenovoTab.cs    Tab9 联想/传奇/助手（密码重置+系统恢复）
│  ├─ MainForm.DademainTab.cs  Tab10 打击/后门
│  └─ RemoteViewForm.cs        远程屏幕窗口（键鼠转发，双通道路由）
├─ JiYuKiller.Agent\          agent.exe（被控端）
├─ JiYuKiller.Host\           命令行工具
└─ JiYuKiller.Tests\           51 项自检（含 3 组 loopback 集成联调）
```

## 界面自检开关（v2.2 新增）
主程序支持两个调试参数，方便在 VSCode / 命令行验证某页布局而不必手点：

    JiYuKiller.App.exe --tab 6 --snapshot D:\tmp\myth.png

- `--tab N`：启动后直接切到第 N 个页签（0 起：0 本机防御/1 密码/2 扫描/3 极域控制台/4 极域增强/5 机房小助手/6 传奇Mythland/7 联想传奇助手/8 教师机渗透/9 打击后门/10 Agent/11 工具箱/12 关于）
- `--snapshot <path>`：窗口显示后把界面存成 PNG（同目录再写 .ok 表示成功、.err 记录异常）

等价环境变量：`JYK_START_TAB`、`JYK_SNAPSHOT`。
用途：改布局后跑一次快照即可确认按钮文字是否被裁剪，无需人工点开每个页签。
