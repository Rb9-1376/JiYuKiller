# 机房 S 模式环境：退出 S 模式并运行 JiYuKiller

> 适用：Windows 10 / 11 专业版（含 "Pro in S mode"）、精简版、老版本 build。
> 脚本：`tools\s-mode\ExitSMode-AndRun.bat`（双击即用，自动提权）
> 测试：`tools\s-mode\Test-ExitSMode.ps1`（50 项自动化用例，全绿）

---

## 1. 为什么 S 模式下什么都跑不起来

S 模式不是"设置里有个开关"，它的本质是一份**代码完整性策略（CI / WDAC）**：

```
C:\Windows\System32\CodeIntegrity\SiPolicy.p7b        ← S 模式的强制策略
C:\Windows\System32\CodeIntegrity\CiPolicies\Active\*.cip
HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy\SkuPolicyRequired = 1   ← 系统声明"必须执行"
```

这份策略只允许 **Microsoft Store 分发的应用**（签名的 appx 包）执行。只要一个 PE 文件不在白名单里——不管它是你写的、是微软签名的、还是从官网下的——`CreateProcess` 都会被内核拦下，表现就是那句

```
此应用无法在你的电脑上运行
若要查找适用于此电脑的版本，请与软件发行者联系。
```

而且它拦的不只是 exe：

| 想干的事 | S 模式下 |
| --- | --- |
| 运行 `JiYuKiller-setup-x64.exe` | 被拦 |
| 运行 `agent.exe` / `JiYuKiller.Host.exe` | 被拦 |
| 运行 .NET 运行时安装包 | 被拦（所以连"先装运行库"这条路也走不通） |
| 运行 cmd 里的第三方 .exe | 被拦 |
| 运行 PowerShell 脚本（`.ps1`） | **可以**（powershell.exe 是系统组件） |
| 改注册表 / 改文件 / 改名策略文件 | **可以**（PowerShell 有权限就行） |

关键结论就一句：**S 模式挡的是"执行第三方 PE"，不挡"用系统自带的 PowerShell 改系统策略"**。所以正确解法是用 PowerShell 把策略改掉、重启，让系统自己不再强制 S 模式，之后再运行软件。

## 2. 官方通道为什么会卡住

官方出口在 `设置 → 更新和安全 → 激活 → 转到 Microsoft Store → 搜索"退出 S 模式" → 获取`。

机房机器卡住的典型原因：

- Microsoft Store 打不开 / 一开就转圈
- Store 自身要更新，但更新下载失败（S 模式下 Store 的更新也走 Store 通道）
- 精简版系统把 Store、App Installer、Xbox 相关组件裁掉了
- 机器不登录微软账号

一旦 Store 这条路死了，官方通道就彻底走不通——这正是你遇到的情况。

## 3. 脚本走的是哪条路

`ExitSMode-AndRun.ps1` 做五件事，全部可逆：

1. **备份**：`SiPolicy.p7b` + `CiPolicies\Active` 清单 + `CI\Policy` 注册表导出 → `%ProgramData%\JiYuKiller\sbackup\<时间戳>\`
2. **提权文件**：`takeown /f … /a` + `icacls … /grant Administrators:F`（TrustedInstaller 保护的文件也能拿下来）
3. **改策略文件**：`SiPolicy.p7b` → `SiPolicy.p7b.jykbak`，`*.cip` → `*.cip.jykbak`（**改名不删除**，随时能改回去）
4. **改注册表**：`SkuPolicyRequired` 置 `0`
5. **重启** → 系统不再强制 S 模式策略，第三方程序可执行

重启后再跑一次脚本加 `-PostReboot`，它会：

- 复核策略是否真的解除（`SkuPolicyRequired=0` 且 `SiPolicy.p7b` 不在位）
- 检查 `.NET 10 Desktop Runtime`（缺就给出下载/离线部署方案）
- 找到安装包 → `--silent` 安装 → 启动主程序
- 顺手加一条防火墙放行规则

## 4. 怎么用（三条命令）

把 `tools\s-mode\` 整个目录和安装包放在同一个文件夹，然后：

```bat
:: ① 先体检（只读，不改任何东西；不用管理员也能看）
ExitSMode-AndRun.bat -DryRun

:: ② 真正解除（会自动请求管理员权限，改完问你要不要立刻重启）
ExitSMode-AndRun.bat

:: ③ 重启之后：验证 + 装软件 + 启动
ExitSMode-AndRun.bat -PostReboot

:: 万一想恢复 S 模式
ExitSMode-AndRun.bat -Rollback
```

参数说明：

| 参数 | 作用 |
| --- | --- |
| `-DryRun` | 只做环境体检 + 预演，不动任何文件与注册表（可用普通权限） |
| `-NoRestart` | 改完不自动重启（机房批量操作建议加，避免误重启别的机器） |
| `-PostReboot` | 重启后验证 + 安装 + 启动 |
| `-Rollback` | 回滚：策略文件改回原名、`SkuPolicyRequired` 恢复 1 |
| `-AppPath <路径>` | 指定安装包（默认在脚本目录、下载、桌面、`C:\JiYuKiller` 里自动找） |
| `-SkipApp` | 只解 S 模式，不启动软件 |

脚本每次运行都会写日志：`%ProgramData%\JiYuKiller\logs\exit-s-mode-<时间>.log`。

## 5. 机房批量做法

S 模式是**每台机器各自的状态**，必须逐台改。实操建议：

1. 找一台管理机，`\\机房教师机\share\` 放好 `s-mode\` 目录 + 安装包
2. 在学生机上（管理员 PowerShell）跑一次：

```powershell
\\TEACHER-PC\share\s-mode\ExitSMode-AndRun.bat -NoRestart
Restart-Computer -Force
```

3. 重启后统一跑：

```powershell
\\TEACHER-PC\share\s-mode\ExitSMode-AndRun.bat -PostReboot
```

4. 如果机房有还原卡 / 冰点，**先解除还原再改**，否则重启后策略会被还原回去——这不是脚本失败，是还原卡把改动吃了。

> 判断是不是还原卡：改完重启，`S 模式判定` 又变回 `Yes`，且 `SiPolicy.p7b.jykbak` 不见了、`SiPolicy.p7b` 又回来了。

## 6. 常见错误与处理

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| `重命名 SiPolicy.p7b 失败：拒绝访问` | 文件被 TrustedInstaller 占用 | 确认是**管理员**窗口；脚本已内置 `takeown/icacls`，再失败就进**安全模式**（安全模式下 CI 策略不强制）改名，然后正常启动 |
| 改完重启，`S 模式判定` 仍是 `Yes` | 组策略/还原卡/系统更新把策略写回 | 加还原卡排除；或用 `-Rollback` 后重来；Win11 上还需额外处理 `VbsSiPolicy.p7b`（本脚本针对 Win10 场景） |
| 重启后软件报"缺少 .NET" | 精简版系统没装 .NET 10 Desktop Runtime | 在**已退 S 模式**的机器上装 `windowsdesktop-runtime-10.0.x-win-x64.exe`；离线机房把安装包一起拷 |
| 启动后立刻退出 | 沙箱/杀软拦 | 看 `%ProgramData%\JiYuKiller\logs`；把安装目录加入杀软排除 |
| 脚本一闪而过 | 无管理员权限或 ExecutionPolicy 被组策略锁死 | 右键 `以管理员身份运行`；组策略锁死时用 `powershell -ExecutionPolicy Bypass -File …` 手动执行 |
| 提示 `不是管理员` 但我是管理员 | UAC 未提升 | 用 bat 启动（内部会提权），不要直接右键 ps1 → "使用 PowerShell 运行" |

## 7. 风险与边界（请先读）

- 改 CI 策略是**系统级改动**。它不会损坏文件，但会让这台机器不再受 S 模式保护——这和微软官方"退出 S 模式"的效果一致，只是没走 Store 授权流程。
- 企业域环境里，组策略可能在下次刷新时把策略写回；这时找管理员在域策略里关闭 S 模式更彻底。
- 回滚用 `-Rollback`，或手动把 `*.jykbak` 改回原名 + `SkuPolicyRequired` 设回 1。
- 本脚本只用于**你自己有管理权限的机器**（机房运维、自己的电脑）。改别人机器上的系统策略属于未授权操作。

## 8. 测试证据

`Test-ExitSMode.ps1` 用"模拟根目录"把 `CodeIntegrity` 与 `SkuPolicyRequired` 搬到临时目录，因此可以在**不动真实系统**的前提下跑完整流程。50 项用例覆盖：

- 判据：S 模式 / 非 S 模式 / 半解除（只有策略文件、只有注册表）三种判定
- DryRun：不修改、不备份、非 S 模式直接结束、非管理员可只读运行
- 执行：策略改名、`.cip` 改名、注册表置 0、备份三件套、日志生成
- 幂等：对已解除环境重复执行不报错
- 回滚：策略恢复原名、注册表恢复 1、`.cip` 全恢复
- 精简系统：缺 `CiPolicies\Active` 目录时不崩
- 安全：非管理员拒绝执行（exit 3）、参数校验（`-Simulate` 缺根目录 exit 2）

运行：

```powershell
powershell -ExecutionPolicy Bypass -File tools\s-mode\Test-ExitSMode.ps1
```

结果：`50 通过 / 0 失败`。
