using System.Diagnostics;
using System.Text;
using Microsoft.Win32;

namespace JiYuKiller.Core.JiYu;

/// <summary>
/// 极域策略开关全集与探测。
/// 31 个 Enable_* 键名来自真实教师端 TeacherMain.exe 的字符串表
/// （见 _analysis\15-真实极域教师端逆向.md §5），是极域能限制学生机的**全部**开关。
/// 用途：① 机房自查——逐项列出本机被开了哪些限制；② 反控制——按项解除并复验。
/// </summary>
public static class PolicyCatalog
{
    public sealed record Item(string Id, string Name, string Group);

    /// <summary>31 项策略（顺序按教师端「策略」页分组整理）。</summary>
    public static readonly Item[] All =
    {
        new("Enable_ScreenBroadcast", "屏幕广播", "教学"),
        new("Enable_VoiceTeaching",  "语音教学", "教学"),
        new("Enable_StudentDemo",    "学生演示", "教学"),
        new("Enable_Monitor",        "屏幕监控", "教学"),
        new("Enable_Control",        "远程控制（被控）", "教学"),
        new("Enable_RemoteCommand",  "远程命令", "教学"),
        new("Enable_RemoteSetting",  "远程设置", "教学"),
        new("Enable_GroupTeaching",  "分组教学", "教学"),
        new("Enable_Whiteboard",     "电子白板", "教学"),
        new("Enable_ShareBoard",     "共享白板", "教学"),
        new("Enable_NetMovie",       "网络影院", "教学"),
        new("Enable_NetRepeat",      "网络重播", "教学"),
        new("Enable_ClassCloud",     "班级云", "教学"),

        new("Enable_FileDistribution","文件分发", "文件"),
        new("Enable_FileCollection",  "文件收集", "文件"),
        new("Enable_FileSubmission",  "文件提交", "文件"),
        new("Enable_AnswerSheet",     "答题卡 / 考试", "课堂"),
        new("Enable_Quiz",            "小测验", "课堂"),
        new("Enable_Response",        "课堂应答", "课堂"),
        new("Enable_Survey",          "问卷调查", "课堂"),
        new("Enable_Chat",            "聊天", "课堂"),
        new("Enable_VoiceChat",       "语音对讲", "课堂"),

        new("Enable_AppPolicy",       "应用程序策略", "管控"),
        new("Enable_WebPolicy",       "上网策略", "管控"),
        new("Enable_UsbPolicy",       "USB 策略", "管控"),
        new("Enable_CDPolicy",        "光驱策略", "管控"),
        new("Enable_PrinterPolicy",   "打印机策略", "管控"),
        new("Enable_Camera",          "摄像头", "管控"),
        new("Enable_BatteryPower",    "电池电量告警", "管控"),
        new("Enable_Wireless",        "无线", "管控"),
    };

    /// <summary>
    /// 已知的极域配置根（注册表，含 32/64 视图与历史版本路径）。
    /// 极域各版本把策略写在 SOFTWARE\TopDomain\… 或 SOFTWARE\Mythware\… 下。
    /// </summary>
    public static readonly string[] Roots =
    {
        @"SOFTWARE\TopDomain",
        @"SOFTWARE\Mythware",
        @"SOFTWARE\TopDomain\e-Learning Class Standard",
        @"SOFTWARE\Mythware\e-Learning Class Standard",
        @"SOFTWARE\Mythware\ClassHub",
        @"SOFTWARE\Mythware\e-Learning Class",
        @"SOFTWARE\WOW6432Node\TopDomain",
        @"SOFTWARE\WOW6432Node\Mythware",
    };
}

/// <summary>单条策略在本机的实测状态。</summary>
public sealed record PolicyState(string Id, string Name, string Group, string State, string Evidence);

/// <summary>策略探测：注册表（HKLM/HKCU × 32/64 视图）+ 安装目录下的 ini/配置文件。</summary>
public static class PolicyScanner
{
    private static readonly RegistryHive[] Hives = { RegistryHive.LocalMachine, RegistryHive.CurrentUser };
    private static readonly RegistryView[] Views = { RegistryView.Registry64, RegistryView.Registry32 };

    /// <summary>扫描本机策略状态。找不到任何配置时，全部返回"未发现配置"。</summary>
    public static List<PolicyState> Scan(Action<string>? log = null)
    {
        var found = new Dictionary<string, (string State, string Evidence)>(StringComparer.OrdinalIgnoreCase);

        foreach (var hive in Hives)
        {
            foreach (var view in Views)
            {
                RegistryKey? baseKey = null;
                try { baseKey = RegistryKey.OpenBaseKey(hive, view); } catch { continue; }
                foreach (var root in PolicyCatalog.Roots)
                {
                    try
                    {
                        using var k = baseKey.OpenSubKey(root);
                        if (k is null) continue;
                        Walk(k, root, hive, view, found);
                    }
                    catch (Exception ex) { log?.Invoke($"[策略] 读取 {hive}\\{view}\\{root} 失败：{ex.Message}"); }
                }
                baseKey.Dispose();
            }
        }

        // 安装目录里的 ini/dat 也带上（极域部分版本把策略写文件）
        foreach (var dir in InstallDirs())
        {
            try
            {
                foreach (var f in Directory.EnumerateFiles(dir, "*.ini"))
                    ScanFile(f, found);
            }
            catch { }
        }

        var list = new List<PolicyState>();
        foreach (var it in PolicyCatalog.All)
        {
            if (found.TryGetValue(it.Id, out var v))
                list.Add(new PolicyState(it.Id, it.Name, it.Group, v.State, v.Evidence));
            else
                list.Add(new PolicyState(it.Id, it.Name, it.Group, "未发现配置", ""));
        }
        log?.Invoke($"[策略] 扫描完成：{list.Count(p => p.State != "未发现配置")}/{list.Count} 项有配置");
        return list;
    }

    private static void Walk(RegistryKey key, string path, RegistryHive hive, RegistryView view,
                             Dictionary<string, (string, string)> found)
    {
        foreach (var name in SafeValueNames(key))
        {
            if (!name.StartsWith("Enable_", StringComparison.OrdinalIgnoreCase)) continue;
            object? val = null;
            try { val = key.GetValue(name); } catch { }
            string st = val switch
            {
                int i => i != 0 ? "已启用" : "已禁用",
                string s when int.TryParse(s, out var n) => n != 0 ? "已启用" : "已禁用",
                _ => val?.ToString() ?? "存在",
            };
            found[name] = (st, $"{hive}\\{view}\\{path}\\{name} = {val}");
        }
        foreach (var sub in SafeSubKeyNames(key))
        {
            try
            {
                using var k = key.OpenSubKey(sub);
                if (k is not null) Walk(k, path + "\\" + sub, hive, view, found);
            }
            catch { }
        }
    }

    private static void ScanFile(string file, Dictionary<string, (string, string)> found)
    {
        string text;
        try { text = File.ReadAllText(file); } catch { return; }
        foreach (var it in PolicyCatalog.All)
        {
            int idx = text.IndexOf(it.Id, StringComparison.OrdinalIgnoreCase);
            if (idx < 0) continue;
            int nl = text.IndexOfAny(new[] { '\r', '\n' }, idx);
            string line = (nl > idx ? text[idx..nl] : text[idx..]).Trim();
            found[it.Id] = ("文件命中", $"{file} → {line}");
        }
    }

    private static IEnumerable<string> SafeValueNames(RegistryKey k)
    {
        try { return k.GetValueNames(); } catch { return Array.Empty<string>(); }
    }

    private static IEnumerable<string> SafeSubKeyNames(RegistryKey k)
    {
        try { return k.GetSubKeyNames(); } catch { return Array.Empty<string>(); }
    }

    /// <summary>枚举极域安装目录（已知版本路径 + 注册表 Uninstall 反查）。</summary>
    public static IEnumerable<string> InstallDirs() => CollectInstallDirs();

    private static List<string> CollectInstallDirs()
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var root in new[] { @"C:\Program Files\Mythware", @"C:\Program Files (x86)\Mythware",
                                     @"C:\Program Files\TopDomain", @"C:\Program Files (x86)\TopDomain" })
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                foreach (var d in Directory.EnumerateDirectories(root))
                    if (seen.Add(d)) result.Add(d);
            }
            catch { }
        }

        foreach (var view in Views)
        {
            RegistryKey? bk = null;
            try { bk = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view); } catch { continue; }
            foreach (var un in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                                       @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" })
            {
                RegistryKey? k = null;
                try { k = bk.OpenSubKey(un); } catch { }
                if (k is null) continue;
                string[] subs;
                try { subs = k.GetSubKeyNames(); } catch { k.Dispose(); continue; }
                foreach (var sub in subs)
                {
                    try
                    {
                        using var app = k.OpenSubKey(sub);
                        var name = app?.GetValue("DisplayName") as string ?? "";
                        bool hit = name.Contains("极域")
                                   || name.Contains("Mythware", StringComparison.OrdinalIgnoreCase)
                                   || name.Contains("TopDomain", StringComparison.OrdinalIgnoreCase);
                        if (!hit) continue;
                        var loc = app?.GetValue("InstallLocation") as string;
                        if (!string.IsNullOrWhiteSpace(loc) && Directory.Exists(loc) && seen.Add(loc))
                            result.Add(loc);
                    }
                    catch { }
                }
                k.Dispose();
            }
            bk?.Dispose();
        }
        return result;
    }
}

/// <summary>
/// 极域「叠加显示」开关。真实教师端自带 TDOvrSet.exe，
/// 命令行 `EnableOverlay` / `DisableOverlay`（RemoteCmd.ini 实证）。
/// 这是屏幕上的红框/水印层，录屏取证时经常要先关掉它。
/// </summary>
public static class OverlayTool
{
    /// <summary>找 TDOvrSet.exe（各版本安装目录）。找不到返回 null。</summary>
    public static string? Find()
    {
        foreach (var dir in PolicyScanner.InstallDirs())
        {
            var p = Path.Combine(dir, TargetCatalogOverlayName);
            if (File.Exists(p)) return p;
        }
        return null;
    }

    private const string TargetCatalogOverlayName = "TDOvrSet.exe";

    /// <summary>执行 EnableOverlay / DisableOverlay，返回 (成功, 输出/原因)。</summary>
    public static (bool Ok, string Message) Run(bool enable)
    {
        var exe = Find();
        if (exe is null) return (false, "未找到 TDOvrSet.exe（本机可能没装极域教师端组件）");
        var arg = enable ? "EnableOverlay" : "DisableOverlay";
        try
        {
            var psi = new ProcessStartInfo(exe, arg)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.GetEncoding(936),
            };
            using var p = Process.Start(psi);
            if (p is null) return (false, "启动失败");
            string o = p.StandardOutput.ReadToEnd();
            p.WaitForExit(8000);
            return (true, $"{Path.GetFileName(exe)} {arg} → 退出码 {p.ExitCode} {o.Trim()}".Trim());
        }
        catch (Exception ex) { return (false, $"执行失败：{ex.Message}"); }
    }
}

/// <summary>
/// 教师端远程命令里的路径宏（RemoteCmd.ini 实证）：
/// &lt;SystemFilesDir&gt; / &lt;WindowsDir&gt; / &lt;TargetFilesDir&gt; / &lt;程序文件目录&gt; / &lt;公用文件目录&gt;。
/// 用宏写命令，任何版本的机器都能跑。
/// </summary>
public static class CommandMacros
{
    public static string Expand(string command, string? jiYuDir = null)
    {
        if (string.IsNullOrEmpty(command)) return command;
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string cf = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string tgt = jiYuDir ?? string.Empty;
        if (tgt.Length == 0)
        {
            var ov = OverlayTool.Find();
            tgt = ov is not null ? (Path.GetDirectoryName(ov) ?? pf) : pf;
        }

        var sb = new StringBuilder(command);
        sb.Replace("<SystemFilesDir>", sys);
        sb.Replace("<WindowsDir>", win);
        sb.Replace("<TargetFilesDir>", tgt);
        sb.Replace("<程序文件目录>", pf);
        sb.Replace("<公用文件目录>", cf);
        // 大小写变体（ini 里若写小写也能展开）
        sb.Replace("<systemfilesdir>", sys);
        sb.Replace("<windowsdir>", win);
        sb.Replace("<targetfilesdir>", tgt);
        return sb.ToString();
    }

    public static readonly (string Macro, string Desc)[] Known =
    {
        ("<SystemFilesDir>", "System32 目录"),
        ("<WindowsDir>", "Windows 目录"),
        ("<TargetFilesDir>", "极域安装目录"),
        ("<程序文件目录>", "Program Files"),
        ("<公用文件目录>", "ProgramData"),
    };
}
