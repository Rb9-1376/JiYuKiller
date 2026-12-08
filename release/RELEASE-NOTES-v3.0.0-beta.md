# JiYuKiller v3.0.0-beta.1 · 测试版发布说明

> **这是测试版（Beta / Pre-release）**，功能与界面仍可能变动，请在自己的授权环境中验证后再用于生产。

- 版本：`3.0.0-beta.1`
- 日期：2026-12-06
- 作者：**Rb9-1376**
- 目标平台：Windows 10 / 11 x64
- 运行依赖：**.NET 10 Desktop Runtime**（`winget install Microsoft.DotNet.DesktopRuntime.10`）

---

## ⚠ 免责声明

本软件仅供 **学习交流 / 技术研究 / 网络安全教学 / 自有设备运维自检** 使用。
严禁用于入侵、控制、干扰他人电脑与网络，严禁用于考试作弊、牟利、报复或任何违法用途。
使用后果由使用者自负。详见 `LICENSE` 与程序内「免责声明」窗口。

---

## 本版亮点

### 1. 四款软件全覆盖
| 软件 | 覆盖内容 |
|---|---|
| 极域电子教室 | 12 个版本族的注册表路径、卸载密码 + Knock 口令、UDP 4705 控制协议、5512 消息通道、4806 屏幕流、教师端 2016/2021 漏洞 |
| 机房管理助手 | 5 个版本区间的临时密码算法（100% 复刻）、用户密码 DES 密文链、注册表清理 |
| 传奇电子教室 | 口令探测（注册表/服务/配置/二进制、多编码评分）、Mythland 控制面（9001） |
| 联想智能云教室 | 控制台密码离线重置（RSA-2048-OAEP）、管理员名读取、SCLTK 系统恢复 |

### 2. 13 个功能页签
本机防御 / 密码破解 / 局域网扫描 / 极域·控制台 / 极域·增强 / 机房小助手 / 传奇·Mythland / 教师机渗透 / 联想·传奇·助手 / 打击·后门 / 我的 Agent / 工具箱 / 关于

### 3. 新增与修复（相对上一版）
- ✅ **启动强制免责声明**：每次启动都弹，不勾选无法进入
- ✅ **版权声明**：程序内第九章 + README + LICENSE（非商业许可）
- ✅ **图文帮助窗口**：Markdown 渲染 + 13 张截图；修复中文路径下「无法访问此页」
- ✅ **多排导航**：改用自绘按钮，修复点页签跳到下一排的问题
- ✅ 按钮文字不再截断（AutoSize 统一）
- ✅ **扫描可停止**（CancellationToken 贯通）
- ✅ **托盘常驻** + 底部状态栏（2 秒刷新四软件运行状态）
- ✅ **挂起模式（幽灵学生机）**：教师端显示在线但无法控制
- ✅ **静默关机**：伪造教师源 IP，学生机执行关机且记录源 IP
- ✅ **SMB 弱口令控制**：27 组口令扫描 → 远程关机 / 投放 Agent
- ✅ **DHCP/PXE 劫持**：伪造 DHCP + TFTP 引导 + PXE 骨架生成
- ✅ **屏幕控制实证**：Agent 通道与极域 UMSP 通道双路推流截图

### 4. 测试
```
== 结果: 73 通过 / 0 失败 ==
```
15 组断言，含 3 组回环集成测试（假教师端 / Agent 端到端 / Mythland / DHCP+TFTP）。

---

## 安装与使用

1. 解压 `JiYuKiller-3.0.0-beta.1-win-x64.zip`
2. 装 .NET 10 Desktop Runtime（首次运行会提示）
3. **右键 → 以管理员身份运行** `JiYuKiller.App\JiYuKiller.App.exe`
4. 阅读并勾选免责声明 → 进入主界面
5. ⑬ 关于 → 打开详细帮助（图文手册）

命令行：`JiYuKiller.Host\JiYuKiller.Host.exe <命令>`（40+ 命令，`help` 查看）
被控端：`JiYuKiller.Agent\agent.exe -server <控制端IP>:9451`

---

## 已知限制（Beta）

1. 极域/联想/助手官方安装包无法离线获取，真机全量回归未完成；协议实现以 11 个开源仓库 + 5 个真实可执行文件反编译为依据。
2. 传奇电子教室仅指纹级覆盖，协议层未完整逆向。
3. 教师机不能纯网络关机（教师端不监听学生侧指令），需走 ⑧/⑨ 页路径。
4. 原始套接字伪造源 IP 需管理员，部分网卡驱动会丢弃伪造包。
5. 蓝屏打击实现有风险，已移到需二次确认的入口。

---

## 校验

- 文件：`JiYuKiller-3.0.0-beta.1-win-x64.zip`
- 包含：`JiYuKiller.App` / `JiYuKiller.Agent` / `JiYuKiller.Host` / `docs` / `README.md` / `LICENSE`
- 源码：同 tag `v3.0.0-beta.1`

作者：**Rb9-1376** · 邮箱：1709854716@qq.com

## 发布资产（四个单文件 exe）

| 文件 | 形态 | 适用系统 |
|---|---|---|
| JiYuKiller-3.0.0-beta.1-setup-x64.exe | 安装程序（推荐） | 64 位 Windows |
| JiYuKiller-3.0.0-beta.1-setup-x86.exe | 安装程序 | 32 位 Windows |
| JiYuKiller-3.0.0-beta.1-portable-x64.exe | 单文件免安装 | 64 位 Windows |
| JiYuKiller-3.0.0-beta.1-portable-x86.exe | 单文件免安装 | 32 位 Windows |

- 单文件：主程序 + Agent + 命令行 Host 全部内嵌，约 2.0 MB，无需解压目录
- 安装程序：可选安装目录、桌面 / 开始菜单快捷方式、开机自启、卸载项（「应用和功能」里可卸载）、防火墙规则
- 静默安装：setup-x64.exe --silent；静默卸载：setup-x64.exe --uninstall
- 应用图标：assets/app.ico（16/24/32/48/64/128/256 共 7 种尺寸），窗口 / 托盘 / 快捷方式 / 安装程序统一
- SHA256SUMS.txt 提供全部资产校验值

## 附加资产：S 模式 / 还原卡机房 · 免 exe・免重启脚本套件

主程序在 S 模式或装有还原卡的机房电脑上根本跑不起来（S 模式只放行商店 appx；还原卡重启回滚）。
这套**纯 PowerShell**脚本不落地 exe、不改系统策略、不重启，双击即可使用：

| 文件 | 大小 | 说明 |
|---|---|---|
| JiYuKiller-Live.bat | 911 B | 双击即用，自动提权并打开 5 页签图形界面 |
| JiYuKiller-Live.ps1 | 60 KB | 全部功能本体：本机防御 / 密码 / 扫描 / 极域指令 |
| JiYuKiller-SMode-Live-v1.0.0.zip | 47 KB | 整包（脚本 + 自检 + 文档 + LICENSE），拷 U 盘即可 |
| Test-JiYuKiller-Live.ps1 | 17 KB | 自检脚本，103 项断言全绿，可自行验证 |

`at
JiYuKiller-Live.bat -Action env                :: 只体检
JiYuKiller-Live.bat -Action defense -DryRun    :: 预演本机防御
JiYuKiller-Live.bat -Action pwd                :: 临时密码 + 极域口令
JiYuKiller-Live.bat -Action scan               :: 扫局域网
JiYuKiller-Live.bat -Action shutdown -TeacherIp 192.168.1.10 -Targets 192.168.1.101-160
`

> 机房那几十台机器**什么都不用装**：在你自己那台普通电脑上跑 scan + shutdown，一次操作全班。
> 若 PowerShell 被压到 ConstrainedLanguage，脚本会主动识别并提示，只保留 env/defense/pwd。
> 细节见仓库 docs/S模式即时可用-无重启方案.md。
