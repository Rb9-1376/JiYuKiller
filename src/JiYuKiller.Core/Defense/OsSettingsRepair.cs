using System.Text;
using Microsoft.Win32;

namespace JiYuKiller.Core.Defense;

/// <summary>
/// 操作系统设置修复 —— SCLTK restore_os_settings 同款（_analysis\work-re\SCLTK\src\main.cpp:1447-1495，
/// hklm/hkcu 注册表根，无重定向视图）。撤销电子教室类软件留下的 IFEO 劫持、策略禁用、
/// 任务栏/文件夹选项禁用、按键禁用与 U 盘禁用。全部操作带 try/catch，返回 (改动计数, 日志)。
/// </summary>
public static class OsSettingsRepair
{
    /// <summary>
    /// 清空 IFEO 映像劫持：遍历 HKLM 下 64 位与 WOW6432Node 两条
    /// "…\Image File Execution Options" 路径的所有子键，删除 Debugger 值。返回 (清除数, 日志)。
    /// </summary>
    public static (int Changed, string Log) ClearAllIFEO()
    {
        int changed = 0;
        var log = new StringBuilder();
        string[] paths =
        {
            @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        };
        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            foreach (var path in paths)
            {
                try
                {
                    using var ifeo = root.OpenSubKey(path, true);
                    if (ifeo == null) continue;
                    foreach (var name in ifeo.GetSubKeyNames())
                    {
                        try
                        {
                            using var sub = ifeo.OpenSubKey(name, true);
                            if (sub == null || sub.GetValue("Debugger") == null) continue;
                            sub.DeleteValue("Debugger");
                            changed++;
                            log.AppendLine($"[IFEO] 清除 Debugger: {path}\\{name}");
                        }
                        catch (Exception ex) { log.AppendLine($"[IFEO] 子键失败 {path}\\{name}: {ex.Message}"); }
                    }
                }
                catch (Exception ex) { log.AppendLine($"[IFEO] 路径失败 {path}: {ex.Message}"); }
            }
        }
        catch (Exception ex) { log.AppendLine($"[IFEO] HKLM 打开失败: {ex.Message}"); }
        return (changed, log.ToString());
    }

    /// <summary>
    /// 恢复操作系统策略：删策略键（Windows System / Internet Explorer / MMC、CurrentVersion\Policies\System / Explorer）、
    /// 删禁用值（SystemRestore\DisableSR、Control Panel\Desktop 超时值）、恢复 DisableSR=0 / ShowTaskViewButton=1 / CheckedValue=1、
    /// 删 Scancode Map / DisabledHotkeys（HKLM+HKCU 都处理）。返回 (改动计数, 日志)。
    /// </summary>
    public static (int Changed, string Log) RestoreOsPolicies()
    {
        int changed = 0;
        var log = new StringBuilder();
        var bases = new[]
        {
            RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64),
            RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64),
            RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry32),
        };
        try
        {
            string[] policyKeys =
            {
                @"Software\Policies\Microsoft\Windows\System",
                @"Software\Policies\Microsoft\Internet Explorer",
                @"Software\Policies\Microsoft\MMC",
                @"Software\Microsoft\Windows\CurrentVersion\Policies\System",
                @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
            };
            (string Path, string Name)[] deleteValues =
            {
                (@"Control Panel\Desktop", "AutoEndTasks"),
                (@"Control Panel\Desktop", "HungAppTimeout"),
                (@"Control Panel\Desktop", "WaitToKillAppTimeout"),
                (@"Control Panel\Desktop", "WaitToKillServiceTimeout"),
            };
            (string Path, string Name, int Value)[] setDwords =
            {
                (@"SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore", "DisableSR", 0),
                (@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowTaskViewButton", 1),
                (@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced\Folder\Hidden\SHOWALL", "CheckedValue", 1),
            };

            // 1) 删策略键
            foreach (var b in bases)
                foreach (var p in policyKeys)
                    if (TryDeleteTree(b, p, log)) changed++;
            // 2) 删禁用值
            foreach (var b in bases)
                foreach (var (p, n) in deleteValues)
                    if (TryDeleteValue(b, p, n, log)) changed++;
            // 3) 恢复开关值（DisableSR=0 / ShowTaskViewButton=1 / CheckedValue=1）
            foreach (var b in bases)
                foreach (var (p, n, v) in setDwords)
                    if (TrySetDword(b, p, n, v, log)) changed++;
            // 4) 撤销按键禁用（Scancode Map 仅 HKLM；DisabledHotkeys 全部基键）
            foreach (var b in bases)
                if (TryDeleteValue(b, @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "DisabledHotkeys", log)) changed++;
            if (TryDeleteValue(bases[0], @"SYSTEM\CurrentControlSet\Control\Keyboard Layout", "Scancode Map", log)) changed++;
        }
        finally
        {
            foreach (var b in bases) b.Dispose();
        }
        return (changed, log.ToString());
    }

    /// <summary>
    /// 极域工具箱同款「一键解禁系统程序」—— 逐项还原 10 个禁用点
    /// （_analysis\14-极域工具箱与硬盘保护卡.md §2.6 main.cpp:512-560）。
    /// 与 RestoreOsPolicies 的区别：这里不删整棵策略键，只把值写成 0，改动最小、可精确报告。
    /// 返回 (改动计数, 日志)。
    /// </summary>
    public static (int Changed, string Log) RestoreToolkitDefaults()
    {
        int changed = 0;
        var log = new StringBuilder();
        var hkcu64 = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
        var hkcu32 = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry32);
        var hklm64 = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        try
        {
            // 8 个策略值 → 0（HKCU，两种视图都写，兼容 32/64 位策略读取）
            (string Path, string Name)[] zeros =
            {
                (@"Software\Policies\Microsoft\Windows\System", "DisableCMD"),
                (@"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableRegistryTools"),
                (@"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableTaskMgr"),
                (@"Software\Microsoft\Windows\CurrentVersion\Policies\System", "DisableLockWorkstation"),
                (@"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoRun"),
                (@"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "RestrictRun"),
                (@"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoLogOff"),
                (@"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "StartMenuLogOff"),
            };
            foreach (var (path, name) in zeros)
            {
                foreach (var baseKey in new[] { hkcu64, hkcu32 })
                {
                    try
                    {
                        using var key = baseKey.OpenSubKey(path, true);
                        if (key?.GetValue(name) == null) continue;
                        key.SetValue(name, 0, RegistryValueKind.DWord);
                        changed++;
                        log.AppendLine($"[解禁] {name} = 0");
                    }
                    catch (Exception ex) { log.AppendLine($"[解禁] {name} 失败: {ex.Message}"); }
                }
            }

            // 2 个 IFEO 劫持（taskkill.exe / ntsd.exe）→ 删 Debugger
            string ifeoRoot = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            string ifeoWow = @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
            foreach (var target in new[] { "taskkill.exe", "ntsd.exe" })
            {
                foreach (var root in new[] { ifeoRoot, ifeoWow })
                {
                    try
                    {
                        using var sub = hklm64.OpenSubKey($@"{root}\{target}", true);
                        if (sub?.GetValue("debugger") == null && sub?.GetValue("Debugger") == null) continue;
                        sub.DeleteValue("debugger", false);
                        sub.DeleteValue("Debugger", false);
                        changed++;
                        log.AppendLine($"[解禁] 清除 IFEO 劫持: {target}");
                    }
                    catch (Exception ex) { log.AppendLine($"[解禁] IFEO {target} 失败: {ex.Message}"); }
                }
            }

            if (changed == 0) log.AppendLine("[解禁] 未发现需要恢复的禁用项（本机是干净的）");
        }
        finally
        {
            hkcu64.Dispose(); hkcu32.Dispose(); hklm64.Dispose();
        }
        return (changed, log.ToString());
    }

    /// <summary>恢复 U 盘：HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR Start=3（手动启动）。返回 (改动计数, 日志)。</summary>
    public static (int Changed, string Log) EnableUsbStorage()
    {
        int changed = 0;
        var log = new StringBuilder();
        try
        {
            using var key = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
                .OpenSubKey(@"SYSTEM\CurrentControlSet\Services\USBSTOR", true);
            if (key == null)
            {
                log.AppendLine("[USB] USBSTOR 服务键不存在");
                return (0, log.ToString());
            }
            if (key.GetValue("Start") is int cur && cur == 3)
            {
                log.AppendLine("[USB] USBSTOR Start 已为 3，无需改动");
                return (0, log.ToString());
            }
            key.SetValue("Start", 3, RegistryValueKind.DWord);
            changed = 1;
            log.AppendLine($"[USB] USBSTOR Start -> 3（恢复 U 盘）");
        }
        catch (Exception ex) { log.AppendLine($"[USB] 失败: {ex.Message}"); }
        return (changed, log.ToString());
    }

    private static bool TryDeleteTree(RegistryKey baseKey, string path, StringBuilder log)
    {
        try
        {
            if (baseKey.OpenSubKey(path, false) == null) return false;
            baseKey.DeleteSubKeyTree(path, false);
            log.AppendLine($"[策略] 删键: {path}");
            return true;
        }
        catch (Exception ex) { log.AppendLine($"[策略] 删键失败 {path}: {ex.Message}"); return false; }
    }

    private static bool TryDeleteValue(RegistryKey baseKey, string subPath, string valueName, StringBuilder log)
    {
        try
        {
            using var key = baseKey.OpenSubKey(subPath, true);
            if (key == null || key.GetValue(valueName) == null) return false;
            key.DeleteValue(valueName);
            log.AppendLine($"[策略] 删值: {subPath} : {valueName}");
            return true;
        }
        catch (Exception ex) { log.AppendLine($"[策略] 删值失败 {subPath} : {valueName}: {ex.Message}"); return false; }
    }

    private static bool TrySetDword(RegistryKey baseKey, string subPath, string valueName, int value, StringBuilder log)
    {
        try
        {
            using var key = baseKey.OpenSubKey(subPath, true) ?? baseKey.CreateSubKey(subPath);
            if (key == null) return false;
            bool same = key.GetValue(valueName) is int i && i == value;
            key.SetValue(valueName, value, RegistryValueKind.DWord);
            if (!same) log.AppendLine($"[策略] 写入 {subPath} : {valueName} = {value}");
            return !same;
        }
        catch (Exception ex) { log.AppendLine($"[策略] 写入失败 {subPath} : {valueName}: {ex.Message}"); return false; }
    }
}
