# JiYuKiller v3.4.1 发布说明（真机修复版）

> 发布日期：2026-12-18　｜　基线：v3.4.0　｜　类型：缺陷修复（真机屏幕监控「仍无效」的两个根因）

## 一、为什么 v3.4.0 在真机上看起来「毫无效果」

对照第三方教师端模拟器 `teacher_sim.py` 逐行复核，并回到真机复测后，确认有两个独立原因：

### 1. 便携引导器版本常量没跟着升级 → 实际启动的还是旧 3.3.0 程序（主因）

- `src/JiYuKiller.Boot/Boot.cs` 里 `Version` 常量写死为 `"3.3.0"`；`tools/build-release.ps1` 打包 v3.4.0 时只改了程序集版本，没改引导器常量。
- v3.4.0 的 `JiYuKiller-3.4.0-portable-x64.exe` 运行时仍把 payload 释放到 `%LOCALAPPDATA%\JiYuKiller\app\3.3.0`；该目录已有旧版 `.ready` 标记，于是**跳过释放，直接启动旧的 App/Core DLL**。
- 所以在真机上看到的标题仍是 v3.3、远程观看窗口仍是旧解析逻辑（0 帧、30 秒后被学生端断连），新加的 UMSP 客户端与 Media Foundation 解码根本没有被执行。
- **修复**：引导器 `Version` 升到 `3.4.1`；`build-release.ps1` 现在会在编译前把 Boot 源码临时副本里的 `Version` 常量强制替换成 `-Version` 参数值，并在找不到常量时报错，杜绝再次错版。主窗口标题/关于页版本号改为读取程序集版本，不再写死。

### 2. 目标是「本机 IP」时，StudentMain 忽略自己发给自己的观看请求（真机实测）

- 真机上用户在装有 JiYuKiller 的学生机（192.168.110.141）上选择观看 `192.168.110.141` 自己：UDP 从 `192.168.110.141:5512` 向同一 IP:5512 发 feature 8，源 IP == 目标自身 IP，StudentMain 不启动编码器，不向该 TCP 连接推流；30 秒后主动关闭连接 → 旧版/新版都会看到 0 帧。
- 反向验证：在同一机房的**另一台机器**（教师机 192.168.110.140）上作为观看端向 192.168.110.141 发 feature 8 + TCP 4806 SHCO 订阅，能稳定收到真实 `HHRF`（H.264 Annex-B）记录；用抓到的记录走 `--prove-view` 在远程屏幕窗口解出 2368×1280 的真实画面。说明 UMSP 客户端逻辑本身可用，失败只发生在「看自己」。
- **修复（v3.4.1）**：`JiYuScreenStream.IsLocalAddress(ip)` 检测目标是否属于本机在用网卡（含回环）。在「④ 极域控制台 → 屏幕监控」中，若目标是本机 IP 且未设置 `JYK_VIEW_LOCAL_IP`，自动改用**本机桌面采集（GDI，约 5 帧/秒）**在同一 `RemoteViewForm` 窗口显示，并在通道日志中明确说明原因；跨机器观看仍走完整真实 UMSP 链路（feature 8 → TCP 4806 SHCO → 12B 外层 TKPC → 按 seq/offset/total 重组 64B 记录头 → H.264 交 Media Foundation 解码出图）。如需强制走 UMSP，可设置环境变量 `JYK_VIEW_LOCAL_IP` 指定另一本机源地址。

### 3. 顺手对齐参考实现的小项

- 活跃分片表上限从 6 调到与模拟器一致的 4（`JiYuScreenStream.HandleFragment`）。
- feature 8 负载（617B）、MESS 包（633B）、停止负载（13B）、HJRF 记录头/分片外层格式补入自检，共新增 20 项断言（含 `IsLocalAddress` 真/假用例）。
- `JiYuKiller.Boot/Boot.cs` 的 `Launch` 以 `CreateNoWindow = true` 启动 `dotnet.exe` 宿主，双击便携版后不再弹出黑色的 dotnet 控制台窗口（真机复测截图见下）。

## 二、验证记录

| 项目 | 结果 |
|---|---|
| 自检 `JiYuKiller.Tests`（Debug） | **122 通过 / 0 失败** |
| `--prove-screen`（本机 Agent JPEG 与 UMSP 模拟服务） | 通过（既有） |
| `--prove-view <真实抓包记录>`（Media Foundation 解码 + 远程窗口显示） | 通过：5 条记录解出 1 帧 2368×1280 并出图 |
| `--prove-selfview 192.168.193.13 selfview-proof.png`（开发机） | 通过：窗口显示 6 帧，图像 2240×1400，通道日志说明本机回退原因 |
| **真机部署（学生机 192.168.110.141）** | 桌面运行 `JiYuKiller-3.4.1-portable-x64.exe` → 释放到 `%LOCALAPPDATA%\JiYuKiller\app\3.4.1`，`dotnet.exe` 运行该目录的 App；主窗标题实测为 **「JiYuKiller 机房工具箱 v3.4.1 —— 反极域 · 密码 · 扫描 · 远控」**，桌面无黑色控制台窗口。截图 `docs/img/v3.4.1-main.png` |
| **真机 GUI 本机屏幕预览** | ④ 极域控制台 → 启动假教师端 → 勾选抢教师身份后列表出现 `192.168.110.140` 与 `192.168.110.141` → 点「开启屏幕监控」：弹出「192.168.110.141 屏幕（本机预览）」窗口，标题帧号持续递增（截取时 帧 26），画面为本机桌面实时镜像；通道日志显示「检测到 192.168.110.141 是本机 IP…已自动切换为本机桌面画面」「本机桌面采集出图：2358x1278」。截图 `docs/img/v3.4.1-selfview.png` |

真机 GUI 复测后已通过界面「停止」关闭假教师端与预览窗口；应用保持运行在主界面。旧的 `JiYuKiller-3.4.0-portable-x64.exe` 已从学生机桌面移走（备份于 `C:\ProgramData\jyk-live\old\JiYuKiller-3.4.0-portable-x64.exe.bak`），桌面只保留 3.4.1 便携包，避免再次误点旧版。详见 `docs/真机实战报告-v3.4.1-2026-12-18.md`。

## 三、产物

`release/v3.4.1/` 下：
- `JiYuKiller-3.4.1-portable-x64.exe` / `JiYuKiller-3.4.1-portable-x86.exe`（便携版，内嵌 payload）
- `JiYuKiller-3.4.1-setup-x64.exe` / `JiYuKiller-3.4.1-setup-x86.exe`（安装向导）
- `SHA256SUMS.txt`；发布说明位于 `release/RELEASE-NOTES-v3.4.1.md`

`release/JiYuKiller.App`、`release/JiYuKiller.Agent`、`release/JiYuKiller.Host` 同步为 3.4.1 展开目录。

当前 x64 便携包 SHA-256：`ae55d932b969cb22730e8aa81b5bb7603d761a293cd6bfbb247a38600a3bbe83`（含无黑窗修复的最终构建；学生机桌面文件与上传回执均为此哈希）。

## 四、使用提醒

- 务必使用 **3.4.1** 的便携/安装包；旧的 3.4.0 包因引导器常量问题仍会启动 3.3.0 旧程序，请勿再用。
- 本机自看现在显示的是本机桌面采集；想验证真实 UMSP 流，请在另一台机器上运行 3.4.1 并观看学生机的 IP（且运行者最好就是该学生机认可的会话教师，或至少源 IP 与被观看机不同）。
