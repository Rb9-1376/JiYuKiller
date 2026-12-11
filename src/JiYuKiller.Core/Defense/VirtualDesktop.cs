using System.Diagnostics;
using System.Runtime.InteropServices;

namespace JiYuKiller.Core.Defense;

/// <summary>
/// 多桌面隔离（隐身桌面）：新建一个 Windows 桌面并把当前显示切过去，
/// 极域的广播/锁屏/窗口枚举都发生在原来的 Default 桌面，学生看不到也锁不到。
/// 依据：_analysis\12-反控工具逆向.md「多桌面工具」与 _analysis\13-窗口化安静逆向.md。
///
/// 安全设计：切换前先备份"当前输入桌面"句柄，30 秒内没有确认就自动切回，
/// 避免 explorer 起不来导致黑屏卡死；也可随时手动切回。
/// </summary>
public static class VirtualDesktop
{
    private const uint GENERIC_ALL = 0x10000000;
    private const uint DESKTOP_CREATEWINDOW = 0x0002;
    private const uint DESKTOP_SWITCHDESKTOP = 0x0100;
    private const uint DESKTOP_ENUMERATE = 0x0040;
    private const uint DESKTOP_WRITEOBJECTS = 0x0080;
    private const uint DESKTOP_READOBJECTS = 0x0001;

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateDesktopW(string name, string? device, IntPtr devMode, uint flags,
                                                uint access, IntPtr sa);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SwitchDesktop(IntPtr desk);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr desk);
    [DllImport("user32.dll")]
    private static extern IntPtr GetThreadDesktop(uint threadId);
    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    private static IntPtr _original;
    private static IntPtr _current;
    private static string _currentName = "";
    private static System.Threading.Timer? _watchdog;

    public static bool IsActive => _current != IntPtr.Zero;
    public static string CurrentName => _currentName;

    /// <summary>
    /// 创建并切换到名为 <paramref name="name"/> 的新桌面，并在其上拉起 explorer 与 ctfmon。
    /// 返回 (是否成功, 日志)。
    /// </summary>
    public static (bool Ok, string Log) CreateAndSwitch(string name = "JYK_Stealth")
    {
        var log = new List<string>();
        if (_current != IntPtr.Zero) return (false, "已经在新桌面上了，请先切回");

        // 1) 记住当前输入桌面（切回用）
        _original = OpenInputDesktop(0, false, DESKTOP_SWITCHDESKTOP | GENERIC_ALL);
        if (_original == IntPtr.Zero)
            _original = GetThreadDesktop(GetCurrentThreadId()); // 兜底：线程桌面
        log.Add(_original == IntPtr.Zero ? "未能取得原桌面句柄（切回可能失败）" : "已备份原桌面句柄");

        // 2) 建新桌面
        IntPtr desk = CreateDesktopW(name, null, IntPtr.Zero, 0,
            DESKTOP_CREATEWINDOW | DESKTOP_SWITCHDESKTOP | DESKTOP_ENUMERATE |
            DESKTOP_WRITEOBJECTS | DESKTOP_READOBJECTS | GENERIC_ALL, IntPtr.Zero);
        if (desk == IntPtr.Zero)
            return (false, $"CreateDesktop 失败：{Marshal.GetLastWin32Error()}");
        log.Add($"已创建桌面 {name}");

        // 3) 在新桌面拉起 shell（不起 explorer 就是黑屏）
        bool shell = false;
        foreach (var (exe, args) in new[]
                 {
                     ("explorer.exe", ""),
                     ("ctfmon.exe", ""),
                 })
        {
            try
            {
                var psi = new ProcessStartInfo(exe, args)
                {
                    UseShellExecute = false,
                    WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                };
                // 关键：让子进程在指定桌面上创建窗口
                psi.Environment["__JYK_DESKTOP"] = name;
                var p = StartOnDesktop(psi, name);
                if (p is not null) { shell = true; log.Add($"{exe} 已在新桌面启动"); }
                else log.Add($"{exe} 启动失败");
            }
            catch (Exception ex) { log.Add($"{exe} 异常：{ex.Message}"); }
        }

        // 4) 切换
        if (!SwitchDesktop(desk))
        {
            var err = Marshal.GetLastWin32Error();
            CloseDesktop(desk);
            return (false, $"SwitchDesktop 失败：{err}（可能需要管理员或在交互式会话内）");
        }
        _current = desk;
        _currentName = name;
        log.Add("已切换到新桌面（极域的广播/锁屏在 Default 桌面上，看不到这里）");

        // 5) 30 秒看门狗：没有确认就自动切回
        if (!shell) log.Add("警告：shell 未启动，30 秒后自动切回");
        _watchdog?.Dispose();
        _watchdog = new System.Threading.Timer(_ =>
        {
            if (IsActive) SwitchBack();
        }, null, TimeSpan.FromSeconds(shell ? 120 : 30), Timeout.InfiniteTimeSpan);

        return (true, string.Join("；", log));
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;   // ← 指定桌面
        public string? lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(string? app, string? cmdLine, IntPtr pa, IntPtr ta,
        bool inherit, uint flags, IntPtr env, string? cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);

    private static Process? StartOnDesktop(ProcessStartInfo psi, string desktop)
    {
        var si = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>(), lpDesktop = desktop };
        string exe = psi.FileName;
        string cmd = string.IsNullOrEmpty(psi.Arguments) ? $"\"{exe}\"" : $"\"{exe}\" {psi.Arguments}";
        if (CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0, IntPtr.Zero,
                psi.WorkingDirectory, ref si, out var pi))
        {
            try { return Process.GetProcessById(pi.dwProcessId); } catch { return null; }
        }
        return null;
    }

    /// <summary>切回原桌面并销毁新桌面。</summary>
    public static (bool Ok, string Log) SwitchBack()
    {
        var log = new List<string>();
        if (_original == IntPtr.Zero) return (false, "没有可切回的原桌面");
        bool ok = SwitchDesktop(_original);
        log.Add(ok ? "已切回原桌面" : $"SwitchDesktop(原) 失败：{Marshal.GetLastWin32Error()}");
        if (_current != IntPtr.Zero)
        {
            try { CloseDesktop(_current); } catch { }
            _current = IntPtr.Zero;
            _currentName = "";
        }
        _watchdog?.Dispose();
        _watchdog = null;
        return (ok, string.Join("；", log));
    }
}
