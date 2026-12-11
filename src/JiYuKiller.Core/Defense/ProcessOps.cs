using System.Diagnostics;
using System.Runtime.InteropServices;

namespace JiYuKiller.Core.Defense;

/// <summary>
/// 进阶进程/驱动操作。全部手法来自官方与实机验证过的工具：
/// · 逐线程 TerminateThread / 挂起恢复 —— 极域工具箱 main.cpp（_analysis\14 §2.2/§2.3）
/// · TDNetFilter IOCTL 0x120014 —— main.cpp:308-334（解除限网）
/// · TDFileFilterPort 软解禁 USB —— main.cpp:335-372（FltLib 通信端口，可逆）
/// · SetWindowDisplayAffinity —— main.cpp:485-492（本窗口不被截屏）
/// 全部需要管理员权限；失败会返回原因而不是抛异常。
/// </summary>
public static class ProcessOps
{
    // ---------- 逐线程强杀 ----------

    private const uint TH32CS_SNAPTHREAD = 0x00000004;
    private const uint THREAD_TERMINATE = 0x0001;
    private const uint PROCESS_SUSPEND_RESUME = 0x0800;

    [StructLayout(LayoutKind.Sequential)]
    private struct THREADENTRY32
    {
        public uint dwSize, cntUsage, th32ThreadID, th32OwnerProcessID;
        public int tpBasePri, tpDeltaPri;
        public uint dwFlags;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool Thread32First(IntPtr snap, ref THREADENTRY32 te);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool Thread32Next(IntPtr snap, ref THREADENTRY32 te);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(uint access, bool inherit, uint tid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateThread(IntPtr h, uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    /// <summary>
    /// 逐线程 TerminateThread 结束进程 —— 能绕过极域/助手对 TerminateProcess 的 hook。
    /// 返回 (是否全部成功, 已终止线程数, 说明)。
    /// </summary>
    public static (bool Ok, int Threads, string Message) KillByThreads(int pid)
    {
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1))
            return (false, 0, $"CreateToolhelp32Snapshot 失败：{Marshal.GetLastWin32Error()}");
        int killed = 0, failed = 0;
        try
        {
            var te = new THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<THREADENTRY32>() };
            bool ok = Thread32First(snap, ref te);
            while (ok)
            {
                if (te.th32OwnerProcessID == (uint)pid)
                {
                    IntPtr ht = OpenThread(THREAD_TERMINATE, false, te.th32ThreadID);
                    if (ht != IntPtr.Zero)
                    {
                        if (TerminateThread(ht, 0)) killed++; else failed++;
                        CloseHandle(ht);
                    }
                    else failed++;
                }
                te.dwSize = (uint)Marshal.SizeOf<THREADENTRY32>();
                ok = Thread32Next(snap, ref te);
            }
        }
        finally { CloseHandle(snap); }
        return (killed > 0 && failed == 0, killed,
                failed == 0 ? $"已逐线程终止 {killed} 个线程" : $"终止 {killed} 个线程，{failed} 个失败（权限不足？）");
    }

    /// <summary>按进程名逐线程强杀（可传 "StudentMain" 或 "StudentMain.exe"）。</summary>
    public static (int Killed, int Failed, string Log) KillByThreads(string processName)
    {
        var name = processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? processName[..^4] : processName;
        int ok = 0, bad = 0;
        var sb = new System.Text.StringBuilder();
        foreach (var p in Process.GetProcessesByName(name))
        {
            try
            {
                var (good, threads, msg) = KillByThreads(p.Id);
                if (good) { ok++; sb.Append($"[{name}:{p.Id}] {msg}  "); }
                else { bad++; sb.Append($"[{name}:{p.Id}] {msg}  "); }
            }
            catch (Exception ex) { bad++; sb.Append($"[{name}] {ex.Message}  "); }
            finally { p.Dispose(); }
        }
        return (ok, bad, sb.ToString().Trim());
    }

    // ---------- 挂起 / 恢复 ----------

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(IntPtr h);
    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(IntPtr h);

    /// <summary>挂起/恢复进程（NtSuspendProcess / NtResumeProcess）。挂起比杀更隐蔽：教师端仍以为在线。</summary>
    public static (bool Ok, string Message) SetSuspended(int pid, bool suspend)
    {
        IntPtr h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid);
        if (h == IntPtr.Zero) return (false, $"OpenProcess 失败：{Marshal.GetLastWin32Error()}（需要管理员）");
        try
        {
            int st = suspend ? NtSuspendProcess(h) : NtResumeProcess(h);
            return (st == 0, st == 0 ? (suspend ? "已挂起" : "已恢复") : $"NTSTATUS=0x{st:X8}");
        }
        finally { CloseHandle(h); }
    }

    /// <summary>按名挂起/恢复全部同名进程。</summary>
    public static (int Done, string Log) SetSuspendedByName(string processName, bool suspend)
    {
        var name = processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? processName[..^4] : processName;
        int done = 0; var sb = new System.Text.StringBuilder();
        foreach (var p in Process.GetProcessesByName(name))
        {
            try
            {
                var (ok, msg) = SetSuspended(p.Id, suspend);
                if (ok) done++;
                sb.Append($"[{name}:{p.Id}] {msg}  ");
            }
            catch (Exception ex) { sb.Append($"[{name}] {ex.Message}  "); }
            finally { p.Dispose(); }
        }
        return (done, sb.ToString().Trim());
    }

    // ---------- 卸掉极域注入的 hook ----------

    /// <summary>
    /// 把自己进程里由极域注入的 LibTDProcHook32/64.dll 卸掉（main.cpp:1180 附近）。
    /// 极域通过全局钩子把"禁止结束进程"注入到每个进程，卸掉后本进程内 TerminateProcess 才生效。
    /// </summary>
    public static (bool Ok, string Message) UnloadJiYuHooks()
    {
        var log = new List<string>();
        bool any = false;
        foreach (var dll in new[] { "LibTDProcHook64.dll", "LibTDProcHook32.dll", "LibTDKeybd.dll" })
        {
            IntPtr h = GetModuleHandleW(dll);
            if (h == IntPtr.Zero) continue;
            any = true;
            bool ok = FreeLibrary(h);
            log.Add($"{dll} → {(ok ? "已卸载" : $"卸载失败({Marshal.GetLastWin32Error()})")}");
        }
        return (any, any ? string.Join("；", log) : "本进程内未加载极域 hook 模块（正常）");
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr GetModuleHandleW(string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeLibrary(IntPtr h);

    // ---------- TDNetFilter 解除限网 ----------

    private const uint GENERIC_READ_WRITE = 0x80000000 | 0x40000000;
    private const uint FILE_SHARE_READ = 1;
    private const uint OPEN_EXISTING = 3;
    private const uint IOCTL_TDNETFILTER_STOP = 0x120014; // CTL_CODE(FILE_DEVICE_NETWORK, 5, METHOD_BUFFERED, ANY)

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(IntPtr h, uint code, IntPtr inBuf, uint inSize,
                                              IntPtr outBuf, uint outSize, out uint ret, IntPtr overlapped);

    /// <summary>
    /// 向极域限网驱动 \\.\TDNetFilter 发终止指令（IOCTL 0x120014）。
    /// 比停服务温和，驱动仍在但停止过滤。
    /// </summary>
    public static (bool Ok, string Message) StopNetFilter()
    {
        IntPtr h = CreateFileW(@"\\.\TDNetFilter", GENERIC_READ_WRITE, FILE_SHARE_READ, IntPtr.Zero,
                               OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1))
            return (false, $"打开 \\\\.\\TDNetFilter 失败：{Marshal.GetLastWin32Error()}（驱动未加载或非管理员）");
        try
        {
            bool ok = DeviceIoControl(h, IOCTL_TDNETFILTER_STOP, IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero);
            return (ok, ok ? "已向 TDNetFilter 发送终止指令（限网解除）"
                           : $"DeviceIoControl 失败：{Marshal.GetLastWin32Error()}");
        }
        finally { CloseHandle(h); }
    }

    // ---------- TDFileFilterPort 软解禁 U 盘 ----------

    [DllImport("fltlib.dll", CharSet = CharSet.Unicode)]
    private static extern int FilterConnectCommunicationPort(string port, uint options, IntPtr ctx,
                                                            ushort ctxSize, IntPtr sec, out IntPtr handle);
    [DllImport("fltlib.dll")]
    private static extern int FilterSendMessage(IntPtr handle, IntPtr inBuf, uint inSize,
                                               IntPtr outBuf, uint outSize, out uint returned);

    /// <summary>
    /// 软解禁 U 盘：通过过滤管理器通信端口 \TDFileFilterPort 发命令字 8（释放 USB 过滤）。
    /// 不删服务、重启即恢复，最适合"临时拷个文件"的场景。
    /// </summary>
    public static (bool Ok, string Message) UsbSoftUnlock()
    {
        int hr = FilterConnectCommunicationPort(@"\TDFileFilterPort", 0, IntPtr.Zero, 0, IntPtr.Zero, out IntPtr hPort);
        if (hr < 0 || hPort == IntPtr.Zero)
            return (false, $"连接 \\TDFileFilterPort 失败（HRESULT=0x{hr:X8}）；驱动未装或非管理员");
        IntPtr buf = Marshal.AllocHGlobal(16);
        try
        {
            for (int i = 0; i < 16; i++) Marshal.WriteByte(buf, i, 0);
            Marshal.WriteInt32(buf, 0, 8); // 命令字 8 = 释放 USB 过滤
            int hr2 = FilterSendMessage(hPort, buf, 16, IntPtr.Zero, 0, out _);
            return (hr2 >= 0, hr2 >= 0 ? "U 盘过滤已软解除（可逆，重启恢复）"
                                       : $"FilterSendMessage 失败（HRESULT=0x{hr2:X8}）");
        }
        finally { Marshal.FreeHGlobal(buf); CloseHandle(hPort); }
    }

    // ---------- TDKeybd 解除键盘/鼠标驱动锁 ----------

    private const uint IOCTL_TDKEYBD_UNLOCK = 0x220000; // _analysis\11 §3：入参 4 字节 BOOL TRUE

    /// <summary>
    /// 解除极域键盘/鼠标驱动锁：向 \\.\TDKeybd 发 IOCTL 0x220000，入参 4 字节 TRUE。
    /// 适用于"键盘被完全锁死、连 Ctrl+Alt+Del 都不响应"的场景（驱动仍在、仅停止过滤）。
    /// </summary>
    public static (bool Ok, string Message) UnlockInputDriver()
    {
        IntPtr h = CreateFileW(@"\\.\TDKeybd", GENERIC_READ_WRITE, FILE_SHARE_READ, IntPtr.Zero,
                               OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == IntPtr.Zero || h == new IntPtr(-1))
            return (false, $"打开 \\\\.\\TDKeybd 失败：{Marshal.GetLastWin32Error()}（驱动未加载或非管理员）");
        IntPtr buf = Marshal.AllocHGlobal(4);
        try
        {
            Marshal.WriteInt32(buf, 0, 1); // TRUE
            bool ok = DeviceIoControl(h, IOCTL_TDKEYBD_UNLOCK, buf, 4, IntPtr.Zero, 0, out _, IntPtr.Zero);
            return (ok, ok ? "键盘/鼠标驱动锁已解除" : $"DeviceIoControl 失败：{Marshal.GetLastWin32Error()}");
        }
        finally { Marshal.FreeHGlobal(buf); CloseHandle(h); }
    }

    // ---------- 本窗口不被截屏 ----------

    private const uint WDA_NONE = 0x0, WDA_EXCLUDEFROMCAPTURE = 0x11;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowDisplayAffinity(IntPtr hwnd, uint affinity);

    /// <summary>让本程序窗口不出现在截屏/录屏里（Win10 2004+ 有效）。</summary>
    public static (bool Ok, string Message) ExcludeFromCapture(IntPtr hwnd, bool enable)
    {
        if (hwnd == IntPtr.Zero) return (false, "窗口句柄为空");
        bool ok = SetWindowDisplayAffinity(hwnd, enable ? WDA_EXCLUDEFROMCAPTURE : WDA_NONE);
        return (ok, ok ? (enable ? "本窗口已排除在截图/录屏之外" : "已恢复正常截图")
                       : $"SetWindowDisplayAffinity 失败：{Marshal.GetLastWin32Error()}");
    }
}
