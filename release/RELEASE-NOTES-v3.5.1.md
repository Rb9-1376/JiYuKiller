# JiYuKiller v3.5.1 发布说明（最终产物）

> 2026-12-18　｜　基线 v3.5.0　｜　程序集 / Boot 常量 / 标题 / 构建脚本统一为 **3.5.1**
> 本说明对应**已封版并重新在学生机真机验证的最终包**；早期阶段性记录的尺寸、哈希与“通道失联/未取回截图”限制均已作废。

## 一、本版修复

### 1. 局域网扫描永久卡在“进行中”

- **现象**：学生端点「扫描网段」后只有“开始扫描”，列表空、停止无效、状态栏不回空闲。
- **根因**：`StartScan` 在异常保护外用空 IP 构造探测报文，`JiYuPacket.BuildMessRequest` 的 `IPAddress.Parse("")` 抛 `FormatException`；按钮事件丢弃 faulted Task，无 `finally` 复位 UI 和 CTS。
- **修正**：合法探测模板；扫描移入后台有界并发（`bounded-async-32/v3.5.1`、并发32）；局部 CTS+try/finally 统一复位；扫描后读 ARP 表补 MAC；类型列改中文 `未知 / 学生 / 教师 ★`。
- **最终封版 DLL 真机验证**：13:09:46→13:09:57 完成，5 台在线，MAC 完整，状态栏“扫描：空闲”，按钮可再点。日志 `docs/evidence-v3.5.1/logs-final-scan.txt`，截图 `docs/img/v3.5.1-sealed-lan.png`；初版最终包 12:57:59→12:58:10 同样通过。

### 2. 教师机远控（v3.5.0 新功能，本轮真机修缺陷并回归）

- **投放重启竞态**：`MediaFs.UploadAsync` 返回时旧 `TeacherMain` 的 TCP4806 仍短暂开放，旧逻辑误判已恢复并继续盲打失败。现先等 4806 断开（最长15秒），再要求连续2.5秒稳定监听才判恢复。真机 12:37:59 确认旧进程断开，教师重开登录后 12:39:06 自动继续，12:39:13 `jya` 回连、12:39:16 上线。
- **广播接口成功但窗口不可见**：后台 STA 窗体只建句柄，`IsWindowVisible=0`。改写消息泵并 `ShowWindow(SW_SHOW)` + `SetWindowPos(HWND_TOPMOST, SWP_SHOWWINDOW)`，记录 `osVisible`，失败如实报错。教师端窗口枚举 `vis=1`、`osVisible=True`，教师与学生的实拍均可见广播卡片，关闭后弹窗消失、监视流继续。
- **最终包真机**：桌面便携包 SHA-256 与发布物一致；提取 App.dll SHA-256 与最终 publish 一致；学生 `dotnet` pid3604 Session1 Responding，无黑色控制台。13:12:10 启动控制面，代理 `jya` pid2356（教师会话1）自动回连；13:12:47 远程 `hostname` 回传 `DESKTOP-67BJ5VG`，截图 `docs/img/v3.5.1-sealed-cmd.png`。另一轮最终包 13:03:23 `whoami /all` 完整回传 Administrator/SID/组成员/完整性/24特权，截图 `docs/img/v3.5.1-whoami.png`、日志 `docs/evidence-v3.5.1/logs351who.txt`（6,426 字节）。
- **操作**：学生 App「教师机远控」→ ①启动控制面 →（已投放自动上线）→ 输入命令点「执行命令」→ 到日志底部看返回。全新教师端点②一键投放后会触发 `TeacherMain` 崩溃退出一次，需教师在本地重开并登录；学生端随后自动继续。详见 `docs/使用手册-图文版.md`。

### 3. 独立帮助与发布脚本

- 重写 `docs/使用手册-图文版.md` 并重新嵌入：最终 v3.5.1 主界面、最终 LAN 真机结果、最终 `whoami`/远程 `hostname` 截图，以及屏幕/广播等历史真机配图。最终 App.dll 离线 `--help --snapshot` 实际渲染成功（`docs/img/v3.5.1-help.png`），页首已是最终 v3.5.1，主图是最终便携包真机截图。
- `tools/build-release.ps1`：构建时在临时副本替换 Boot 版本常量，正确复制新版说明与 README/LICENSE。
- `tools/package-release.ps1`：改为带上完整 docs（图文手册、报告、截图与日志证据）和发布说明；脚本纯 ASCII 以兼容 Windows PowerShell 5。
- 更正早期不完整抓取口径：默认 `whoami /all` 的完整界面日志是 **6,426 字节**（不是中途统计的 10,776）；最终包部署、截图和命令均已重新验证，旧阶段说明中的未完成项不再适用。

## 二、真机反应与边界（如实）

- 教师端 TCP4806 预认证上传会让 `TeacherMain.exe` 崩溃退出一次，需教师在本地重新打开并登录；这是该链固有副作用。`jya` 是独立 WinExe，不装服务、不写自启动，实测继续存活。
- 历史日志另有 `TeacherMain` 原生崩溃 `ntdll.dll 10.0.19041.7725 + 0x42c4d`、`0xc0000005`；未做内存转储/调用栈定位，**不宣称已根因修复**。最终检查教师 `TeacherMain` pid5512、`jya` pid2356 均 Session1、Responding=True。
- 控制需要学生→教师 IP 可达、教师机防火墙允许学生 TCP9451；代理运行在已登录交互会话，管理员权限等于教师登录账号（本测试 Administrator）。不覆盖 UAC 安全桌面/锁屏/未登录会话。
- 仅 Windows 10 x64 下对极域教师端 2.7.0.13488 / 2016 实测；其他年份、跨VLAN及多小时压测未验证。

## 三、验证与最终产物

- `dotnet run --project src/JiYuKiller.Tests/JiYuKiller.Tests.csproj -c Debug --no-restore`：**135 通过 / 0 失败**。
- 以下四个引导器位于 `release/v3.5.1/`，与同目录 `SHA256SUMS.txt` 一致：

| 文件 | 大小（字节） | SHA-256 |
|---|---:|---|
| JiYuKiller-3.5.1-portable-x64.exe | 6,543,872 | `2c3a760f5d6f29d1e52fedf96026821c83fc7012c3970d189dfb5928f08fb630` |
| JiYuKiller-3.5.1-portable-x86.exe | 6,544,384 | `ab25eef181f46bbcdc3bf226c5054a254697d311bf0f8d1822eba3b484a23b4e` |
| JiYuKiller-3.5.1-setup-x64.exe | 6,543,872 | `3b9180f4a4c785235de122ff2a488d77b8f9216e7979b288e594609372e3a8c4` |
| JiYuKiller-3.5.1-setup-x86.exe | 6,544,384 | `b355bdd22d5074fc063fdfe0245eb6ace9db1d8ce71e08253fc4ddfd1564b296` |

- 最终 App.dll **6,495,232 字节**、SHA-256 `99a631d526ff8ef3bc7a71d6f3ad3b8289af84a54ac074d92b12e4a9fcc87353`；Core.dll 320,512 字节。体积增大来自嵌入帮助的最终真机图及图像资源，不是额外运行时依赖。需要 .NET 10 Desktop Runtime；教师端代理仅需 .NET Framework 4.x。
- `release/JiYuKiller.{App,Agent,Host}` 已同步最终 publish；`release/JiYuKiller-3.5.1-win-x64.zip` 为完整绿色包（内含最终运行目录、完整 docs/帮助/报告/证据与发布说明）；zip 自身体积/哈希在最终交付答复中给出，不写入包内文档以避免自引用。
- 详细真机记录：`docs/真机实战报告-v3.5.1-2026-12-18.md`；图文手册：`docs/使用手册-图文版.md`。未进行 GitHub 发布。
