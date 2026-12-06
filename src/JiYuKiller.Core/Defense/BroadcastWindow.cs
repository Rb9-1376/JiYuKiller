using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace JiYuKiller.Core.Defense;

/// <summary>
/// 极域全屏广播窗口化（JiYuTrainer / Hack-StudentMain 同源能力）：
/// 把 StudentMain 的全屏广播窗口改成普通窗口（WS_OVERLAPPEDWINDOW），可移动/最小化/切走；
/// 一键恢复原样式与位置。纯窗口消息实现，不注入进程。
/// </summary>
public static class BroadcastWindow
{
    public sealed record WindowInfo(IntPtr Hwnd, string Title, string ClassName, int Width, int Height, string ProcessName);

    private static readonly List<(IntPtr Hwnd, long Style, long ExStyle, RECT Rect, bool TopMost)> Originals = new();

    public const int GWL_STYLE = -16;
    public const int GWL_EXSTYLE = -20;
    public const long WS_CAPTION = 0x00C00000;
    public const long WS_POPUP = 0x80000000L;
    public const long WS_OVERLAPPEDWINDOW = 0x00CF0000;
    public const long WS_VISIBLE = 0x10000000;
    public const long WS_CLIPCHILDREN = 0x02000000;
    public const long WS_EX_TOPMOST = 0x8;
    public const uint SWP_FRAMECHANGED = 0x0020;
    public const uint SWP_SHOWWINDOW = 0x0040;
    public const uint SWP_NOZORDER = 0x0004;

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern int GetWindowTextLength(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int count);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr hWnd, StringBuilder name, int count);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern long GetWindowLongPtr(IntPtr hWnd, int index);
    [DllImport("user32.dll")] public static extern long SetWindowLongPtr(IntPtr hWnd, int index, long value);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);

    /// <summary>枚举候选广播窗口：目标进程的可见顶层窗口，且（全屏 或 类名/标题命中广播特征）。</summary>
    public static List<WindowInfo> FindCandidates()
    {
        var result = new List<WindowInfo>();
        int sw = Screen.PrimaryScreen?.Bounds.Width ?? 1920;
        int sh = Screen.PrimaryScreen?.Bounds.Height ?? 1080;
        EnumWindows((h, _) =>
        {
            try
            {
                if (!IsWindowVisible(h)) return true;
                var sb = new StringBuilder(256);
                GetWindowText(h, sb, 256);
                string title = sb.ToString();
                var cn = new StringBuilder(256);
                GetClassName(h, cn, 256);
                string cls = cn.ToString();
                if (!GetWindowRect(h, out var rc)) return true;
                int w = rc.Right - rc.Left, hh = rc.Bottom - rc.Top;
                if (w <= 0 || hh <= 0) return true;

                uint pid; GetWindowThreadProcessId(h, out pid);
                string proc = "";
                try { proc = Process.GetProcessById((int)pid).ProcessName; } catch { }
                bool targetProc = proc.Length > 0 && TargetCatalog.Classify(proc + ".exe") != "未知";
                bool fullscreen = w >= sw - 2 && hh >= sh - 2;
                bool broadcastName = cls.Contains("Broadcast", StringComparison.OrdinalIgnoreCase)
                    || title.Contains("广播", StringComparison.Ordinal)
                    || title.Contains("屏幕", StringComparison.Ordinal)
                    || cls.StartsWith("TD", StringComparison.OrdinalIgnoreCase);
                if (targetProc && (fullscreen || broadcastName))
                    result.Add(new WindowInfo(h, title, cls, w, hh, proc));
            }
            catch { }
            return true;
        }, IntPtr.Zero);
        return result;
    }

    /// <summary>把候选广播窗口全部窗口化（保存原始样式/位置，可恢复）。返回处理数。</summary>
    public static int WindowizeAll()
    {
        int n = 0;
        foreach (var wi in FindCandidates())
        {
            try
            {
                if (!Originals.Any(o => o.Hwnd == wi.Hwnd))
                {
                    GetWindowRect(wi.Hwnd, out var rect);
                    Originals.Add((wi.Hwnd, GetWindowLongPtr(wi.Hwnd, GWL_STYLE), GetWindowLongPtr(wi.Hwnd, GWL_EXSTYLE), rect,
                        (GetWindowLongPtr(wi.Hwnd, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0));
                }
                long style = GetWindowLongPtr(wi.Hwnd, GWL_STYLE);
                long newStyle = (style & ~(WS_POPUP)) | WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN;
                SetWindowLongPtr(wi.Hwnd, GWL_STYLE, newStyle);
                SetWindowLongPtr(wi.Hwnd, GWL_EXSTYLE, GetWindowLongPtr(wi.Hwnd, GWL_EXSTYLE) & ~WS_EX_TOPMOST);
                int w = Math.Min(960, wi.Width), h = Math.Min(600, wi.Height);
                SetWindowPos(wi.Hwnd, IntPtr.Zero, 80, 80, w, h,
                    SWP_FRAMECHANGED | SWP_SHOWWINDOW | SWP_NOZORDER);
                n++;
            }
            catch { }
        }
        return n;
    }

    /// <summary>恢复所有被窗口化的窗口到原始样式/位置。返回恢复数。</summary>
    public static int RestoreAll()
    {
        int n = 0;
        foreach (var o in Originals.ToList())
        {
            try
            {
                SetWindowLongPtr(o.Hwnd, GWL_STYLE, o.Style);
                SetWindowLongPtr(o.Hwnd, GWL_EXSTYLE, o.ExStyle);
                SetWindowPos(o.Hwnd, IntPtr.Zero, o.Rect.Left, o.Rect.Top,
                    o.Rect.Right - o.Rect.Left, o.Rect.Bottom - o.Rect.Top,
                    SWP_FRAMECHANGED | SWP_SHOWWINDOW | SWP_NOZORDER);
                n++;
            }
            catch { }
            finally { Originals.Remove(o); }
        }
        return n;
    }

    public static int SavedCount => Originals.Count;
}

/// <summary>
/// 输入劫持（JiYuKiller 同源）：全局低级键鼠钩子，吞掉本机键盘/鼠标事件，
/// 让教师端遥控/监控时看到"无输入"。Start 后 Enabled=true，Stop 卸载钩子。
/// 注意：需在带消息循环的线程上安装（GUI 主线程即可）。
/// </summary>
public static class InputHijack
{
    public const int WH_KEYBOARD_LL = 13;
    public const int WH_MOUSE_LL = 14;
    public delegate IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr SetWindowsHookEx(int idHook, HookProc lpfn, IntPtr hMod, uint dwThreadId);
    [DllImport("user32.dll")] private static extern bool UnhookWindowsHookEx(IntPtr hhk);
    [DllImport("user32.dll")] private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr GetModuleHandle(string? name);

    private static IntPtr _kb, _ms;
    private static HookProc? _kbProc, _msProc;
    public static bool Enabled => _kb != IntPtr.Zero;

    public static bool Start()
    {
        if (Enabled) return true;
        try
        {
            _kbProc = KbHook; _msProc = MsHook;
            _kb = SetWindowsHookEx(WH_KEYBOARD_LL, _kbProc, GetModuleHandle(null), 0);
            _ms = SetWindowsHookEx(WH_MOUSE_LL, _msProc, GetModuleHandle(null), 0);
            return _kb != IntPtr.Zero || _ms != IntPtr.Zero;
        }
        catch { return false; }
    }

    public static void Stop()
    {
        if (_kb != IntPtr.Zero) { UnhookWindowsHookEx(_kb); _kb = IntPtr.Zero; }
        if (_ms != IntPtr.Zero) { UnhookWindowsHookEx(_ms); _ms = IntPtr.Zero; }
        _kbProc = null; _msProc = null;
    }

    private static IntPtr KbHook(int nCode, IntPtr wParam, IntPtr lParam) => nCode >= 0 ? (IntPtr)1 : CallNextHookEx(_kb, nCode, wParam, lParam);
    private static IntPtr MsHook(int nCode, IntPtr wParam, IntPtr lParam) => nCode >= 0 ? (IntPtr)1 : CallNextHookEx(_ms, nCode, wParam, lParam);
}

/// <summary>
/// 全局热键宿主：后台线程消息循环 + NativeWindow，注册 WM_HOTKEY。
/// 用于"紧急全屏/紧急窗口化"一键切换（默认 Ctrl+Shift+F11 窗口化、Ctrl+Shift+F12 恢复）。
/// </summary>
public sealed class HotkeyHost : IDisposable
{
    public const int WM_HOTKEY = 0x0312;
    public const uint MOD_ALT = 0x1, MOD_CONTROL = 0x2, MOD_SHIFT = 0x4, MOD_WIN = 0x8;

    [DllImport("user32.dll")] private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);
    [DllImport("user32.dll")] private static extern bool UnregisterHotKey(IntPtr hWnd, int id);

    private sealed class MessageWindow : NativeWindow
    {
        public Action<int>? OnHotkey;
        public MessageWindow() { CreateHandle(new CreateParams { Caption = "JiYuKillerHotkey" }); }
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_HOTKEY) OnHotkey?.Invoke(m.WParam.ToInt32());
            base.WndProc(ref m);
        }
    }

    private MessageWindow? _wnd;
    private readonly Thread _thread;
    private bool _disposed;
    private readonly ManualResetEventSlim _ready = new(false);

    public event Action<int>? Pressed;

    public HotkeyHost()
    {
        _thread = new Thread(() =>
        {
            _wnd = new MessageWindow { OnHotkey = id => Pressed?.Invoke(id) };
            _ready.Set();
            Application.Run();
        })
        { IsBackground = true };
        _thread.SetApartmentState(ApartmentState.STA);
        _thread.Start();
        _ready.Wait(2000);
    }

    public bool Register(int id, uint modifiers, uint vk)
    {
        var h = _wnd?.Handle ?? IntPtr.Zero;
        return h != IntPtr.Zero && RegisterHotKey(h, id, modifiers, vk);
    }

    public void Unregister(int id)
    {
        var h = _wnd?.Handle ?? IntPtr.Zero;
        if (h != IntPtr.Zero) UnregisterHotKey(h, id);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { Application.ExitThread(); } catch { }
    }
}
