# JiYuKiller S 模式即时版 v3.7.1

版本与主程序 **3.7.1** 对齐。它是可审计的 PowerShell 脚本包，不依赖 JiYuKiller.exe 或 .NET 10；**不等于绕过 S 模式**。Windows 的 S 模式仍由 WDAC 策略限制任意桌面程序运行，纯 PowerShell 也受语言模式与内核策略约束。离线工具用于管理员自有机房：

1. `ExitSMode-AndRun.bat -DryRun` 先只读体检；按原流程解除 S 模式后重启（需要授权的策略变更，可能要求管理员，若是组织设备还需组织批准）。脚本会识别 `ConstrainedLanguage` 并如实报错，不会伪装绕过。
2. `ExitSMode-AndRun.bat -PostReboot` 或按原流程重启验证后运行 `JiYuKiller-Live.bat`。普通可执行版仍应在退出 S 模式后使用，不存在“免管理员改 HKLM”的承诺。
3. `JiYuKiller-Live.bat` GUI 和 `powershell -File JiYuKiller-Live.ps1 -Action …` 命令行随主程序保留原即时功能。运行日志在脚本旁或输出目录；无网络下载、无外部 EXE 释放是这一脚本版的边界。

## v3.7.1 同步的机房助手密码能力

针对实测 about.exe 10.2 的注册表语义，主程序和本脚本使用同一规则：

- 权威值：64 位 `HKLM\SOFTWARE\zz`；候选缓存：`HKCU\Software\n`。
- 若 `n` 是规范 Base64 的 DES-CBC/PKCS7 密文，则解出的是**候选**。仅当 `MD5小写hex(ASCII(n))` 的第 11–30 个字符等于 `zz` 时才确认候选为当前密码。
- `zz` 是截短的 MD5 校验值，无法从中直接逆出任意强密码。不同步或缺失 `n` 时，可以内置字典或用户自备 UTF-8 字典（每行一个）验证；未命中只报告尝试数量与未知，绝不把旧候选当真实密码。
- 自定义新密码限 6–127 个可打印 ASCII。程序生成密文和摘要并回读；修改 `HKLM` 需足够权限。写前保留旧值，失败时尝试恢复原 `zz/n`。
- 将密码重置为 `114514` 时，预期 `zz=5944217e9577a0857d4a`；缓存 `n=LN9dhgwoq+s=`。这是授权自有机房的运维重置，不是默认口令声明。
- **真实验收**：运行中的 about.exe 会把当前口令缓存在内存，因此修改后要重新打开 about.exe，从真实“退出程序”框输入新口令；看到成功提示才称生效。主程序已用真实退出框验证自定义密码 `Seal370!` 和重置 `114514`；S 模式脚本以自动化断言验证算法、注册表写前/回读/回滚、输入拒绝和版本，最终脚本重置后，真机退出框输入 `114514` 可退出 about.exe；脚本 GUI 仍只宣称构建与实机启动验证，不把每个按钮都宣称为逐项截图验收。

## 文件与离线自检

- `JiYuKiller-Live.ps1` / `.bat`：即时脚本和 GUI 启动器。
- `ExitSMode-AndRun.ps1` / `.bat`：策略体检、解除/回滚/重启后验证的原流程。
- `Test-JiYuKiller-Live.ps1`：密码加密/校验/读写回滚、版本对齐及保留功能自检。
- `Test-ExitSMode.ps1`：退出 S 模式流程的离线断言。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Test-JiYuKiller-Live.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\Test-ExitSMode.ps1
```

最终 3.7.1 的 S 模式自检为 **133 通过 / 0 失败**。请只从本仓库的正式 Release 下载 `JiYuKiller-S-Mode-3.7.1.zip`，核对其 SHA-256；不要把第三方重新打包的执行文件放进脚本目录。脚本测试不得修改无关生产机；本次只在受控测试环境或隔离路径操作。

## 3.7.1 封版前双端修正

- 旧 DMOC 消息/远程运行封包长度少了 28 字节、运行命令参数偏移有误，已修复并以还原后的真实总长 582/954/906 字节做回归。
- 教师机 `.140` 发往真实学生机 `.141`：原生消息气泡可见；远程运行在目标端生成 `S371_OK` 文件。
- 黑屏/恢复帧未观察到可靠效果，GUI 不再提供这两个按钮；不要依据旧版说明认为已验证。
