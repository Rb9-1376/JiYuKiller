using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace JiYuKiller.Core.Defense;

/// <summary>
/// 极域全屏广播「容器包裹式」窗口化。
///
/// 与旧做法（改 GWL_STYLE + SetWindowPos）的关键区别，来自 `可窗口化安静` 的实测实现
/// （_analysis\13-窗口化安静逆向.md §2）：
///   1) **不动极域窗口自身的样式**，而是新建一个自己的普通窗口当"容器"，再 SetParent 把
///      极域广播窗口挂进去 —— 零侵入、不与极域自身的 SetWindowPos 拉锯；
///   2) 容器 WM_SIZE（Form.Resize）时把子窗口 MoveWindow 拉满 —— 否则 TDDesk Render Window
///      仍按全屏尺寸绘制，出现裁切/黑边；
///   3) 全量 EnumWindows 周期复查（这里由 GUI 守护定时器驱动），新广播自动补包裹、
///      已销毁的句柄自动清理，模式从"一次性的改样式"升级为"持续守护"。
/// 匹配规则也加了白名单：只碰 MFC 类名前缀 "Afx:"、类名前缀 "TD"、或标题命中广播关键字的窗口。
/// </summary>
public static class BroadcastWindow
{
    public sealed record WindowInfo(IntPtr Hwnd, string Title, string ClassName, int Width, int Height, string ProcessName);

    public const int GWL_STYLE = -16;
    public const int GWL_EXSTYLE = -20;
    public const long WS_CAPTION = 0x00C00000;
    public const long WS_POPUP = 0x80000000L;
    public const long WS_CHILD = 0x40000000L;
    public const long WS_OVERLAPPEDWINDOW = 0x00CF0000;
    public const long WS_VISIBLE = 0x10000000;
    public const long WS_CLIPCHILDREN = 0x02000000;
    public const long WS_EX_TOPMOST = 0x8;
    public const uint SWP_FRAMECHANGED = 0x0020;
    public const uint SWP_SHOWWINDOW = 0x0040;
    public const uint SWP_NOZORDER = 0x0004;
    public const uint SWP_NOACTIVATE = 0x0010;

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT { public int Left, Top, Right, Bottom; }

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int count);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr hWnd, StringBuilder name, int count);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] public static extern long GetWindowLongPtr(IntPtr hWnd, int index);
    [DllImport("user32.dll")] public static extern long SetWindowLongPtr(IntPtr hWnd, int index, long value);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr hWnd, int x, int y, int w, int h, bool repaint);
    [DllImport("user32.dll")] public static extern IntPtr SetParent(IntPtr child, IntPtr parent);
    [DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr child);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern bool SetWindowText(IntPtr hWnd, string text);
    [DllImport("user32.dll")] public static extern int GetSystemMetrics(int index);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int cmd);

    private sealed class Wrapped
    {
        public IntPtr Host;        // 极域广播窗口
        public IntPtr Container;   // 我们的容器窗口
        public IntPtr View;        // 容器内的渲染子窗口（可能为空）
        public long Style, ExStyle;
        public RECT Rect;
        public string Title = "";
        public Form? Form;          // 必须强引用，否则 GC 回收容器句柄，包裹立刻失效
    }

    private static readonly List<Wrapped> _list = new();

    /// <summary>
    /// 自测用：把指定进程名也当成"目标进程"来匹配候选窗口（正常运行时为 null）。
    /// 生产逻辑不变，避免为了测试放宽真实的白名单。
    /// </summary>
    public static string? ProcessWhitelistOverride { get; set; }

    /// <summary>最近一次包裹的调试信息（自测用）。</summary>
    public static string DebugLast { get; private set; } = "";

    // 我们自己创建的容器窗口句柄，用于把自己排除在扫描结果之外
    private static readonly HashSet<IntPtr> _containers = new();

    private static readonly string SelfProcessName =
        System.Diagnostics.Process.GetCurrentProcess().ProcessName;

    /// <summary>枚举候选广播窗口（白名单：Afx: 类名 / TD 前缀 / 标题命中广播关键字 / 全屏）。</summary>
    public static List<WindowInfo> FindCandidates()
    {
        var result = new List<WindowInfo>();
        int sw = GetSystemMetrics(0); // SM_CXSCREEN
        int sh = GetSystemMetrics(1);
        if (sw <= 0) sw = 1920;
        if (sh <= 0) sh = 1080;

        EnumWindows((h, _) =>
        {
            try
            {
                if (!IsWindowVisible(h)) return true;
                if (_list.Any(w => w.Host == h)) return true;              // 已包裹
                if (GetParent(h) != IntPtr.Zero) return true;               // 只处理顶层窗口

                var sb = new StringBuilder(256);
                GetWindowText(h, sb, 256);
                string title = sb.ToString();
                var cn = new StringBuilder(256);
                GetClassName(h, cn, 256);
                string cls = cn.ToString();
                if (!GetWindowRect(h, out var rc)) return true;
                int w = rc.Right - rc.Left, hh = rc.Bottom - rc.Top;
                if (w < 200 || hh < 150) return true;

                uint pid; GetWindowThreadProcessId(h, out pid);
                string proc = "";
                try { proc = Process.GetProcessById((int)pid).ProcessName; } catch { }

                // 跳过我们自己造出来的容器窗口，避免"包裹容器再包裹"自我增殖
                if (_containers.Contains(h)) return true;
                // 生产环境里自家进程的窗口一律不碰；自测时用 override 显式放行本进程
                if (ProcessWhitelistOverride is null && proc.Length > 0 &&
                    proc.Equals(SelfProcessName, StringComparison.OrdinalIgnoreCase)) return true;

                bool targetProc = proc.Length > 0 &&
                    (TargetCatalog.Classify(proc + ".exe") != "未知" ||
                     (ProcessWhitelistOverride is not null &&
                      string.Equals(proc, ProcessWhitelistOverride, StringComparison.OrdinalIgnoreCase)));
                if (!targetProc) return true;

                bool mfc = cls.StartsWith("Afx:", StringComparison.Ordinal);
                bool td = cls.StartsWith("TD", StringComparison.OrdinalIgnoreCase);
                bool titleHit = JiYuKnownTitles().Any(t => title.Contains(t, StringComparison.Ordinal));
                bool fullscreen = w >= sw - 2 && hh >= sh - 2;

                if (mfc || td || titleHit || (fullscreen && title.Length > 0))
                    result.Add(new WindowInfo(h, title, cls, w, hh, proc));
            }
            catch { }
            return true;
        }, IntPtr.Zero);
        return result;
    }

    private static string[] JiYuKnownTitles() => new[]
    {
        "屏幕广播", "正在共享屏幕", "BlackScreen", "想让你安静", "想让你答题", "考试", "抢答",
        "学生演示", "黑屏安静", "TDDesk",
    };

    /// <summary>
    /// 包裹所有未包裹的广播窗口（幂等）。返回本次新增包裹数。
    /// 由 GUI 守护定时器周期调用即形成"持续守护"。
    /// </summary>
    public static int WindowizeAll()
    {
        // 1) 清理已失效的句柄（老师关掉广播/换了模式）
        for (int i = _list.Count - 1; i >= 0; i--)
        {
            var w = _list[i];
            bool hostDead = !IsWindow(w.Host);
            bool containerDead = !IsWindow(w.Container);
            if (hostDead || containerDead)
            {
                if (containerDead == false)
                {
                    try
                    {
                        if (!hostDead) Detach(w);      // 还原窗口样式与位置
                        _containers.Remove(w.Container);
                        var f = Control.FromHandle(w.Container) as Form;
                        f?.BeginInvoke(new Action(() => f.Close()));
                    }
                    catch { }
                }
                _list.RemoveAt(i);
            }
        }

        // 2) 新增包裹
        int added = 0;
        foreach (var wi in FindCandidates())
        {
            try
            {
                if (Wrap(wi)) added++;
            }
            catch { }
        }
        return added;
    }

    private static bool Wrap(WindowInfo wi)
    {
        var form = new Form
        {
            Text = $"屏幕广播（已窗口化）— {wi.ProcessName} · JiYuKiller",
            StartPosition = FormStartPosition.Manual,
            Location = new Point(80 + 28 * _list.Count, 80 + 24 * _list.Count),
            ClientSize = new Size(960, 600),
            MinimumSize = new Size(480, 320),
            ShowInTaskbar = true,
            TopMost = false,
            BackColor = Color.Black,
            Icon = SystemIcons.Application,
        };

        var w = new Wrapped
        {
            Form = form,
            Host = wi.Hwnd,
            Container = form.Handle,
            Style = GetWindowLongPtr(wi.Hwnd, GWL_STYLE),
            ExStyle = GetWindowLongPtr(wi.Hwnd, GWL_EXSTYLE),
            Title = wi.Title,
        };
        GetWindowRect(wi.Hwnd, out w.Rect);

        // 关键：先把窗口改成子窗口（去 WS_POPUP / 加 WS_CHILD），否则 SWP_FRAMECHANGED
        // 会让窗口管理器把它当成顶层窗口重新挂回桌面，SetParent 立刻失效。
        long style = w.Style;
        style &= ~(long)WS_POPUP;
        style |= WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN;
        SetWindowLongPtr(wi.Hwnd, GWL_STYLE, style);

        IntPtr prevParent = SetParent(wi.Hwnd, form.Handle);
        DebugLast = $"SetParent prev=0x{prevParent:X} err={Marshal.GetLastWin32Error()} container=0x{form.Handle:X} parentNow=0x{GetParent(wi.Hwnd):X}";

        SetWindowLongPtr(wi.Hwnd, GWL_EXSTYLE, w.ExStyle & ~WS_EX_TOPMOST);
        SetWindowPos(wi.Hwnd, IntPtr.Zero, 0, 0, form.ClientSize.Width, form.ClientSize.Height,
            SWP_FRAMECHANGED | SWP_SHOWWINDOW | SWP_NOACTIVATE);

        // 渲染子窗口（TDDesk Render Window / 试卷）跟随容器尺寸
        w.View = FindRenderChild(wi.Hwnd);
        if (w.View != IntPtr.Zero)
            MoveWindow(w.View, 0, 0, form.ClientSize.Width, form.ClientSize.Height, true);

        form.Resize += (s, e) => Follow(w);
        form.FormClosing += (s, e) =>
        {
            try
            {
                Detach(w);
                _containers.Remove(w.Container);
                _list.Remove(w);
            }
            catch { }
        };

        _containers.Add(form.Handle);
        _list.Add(w);
        form.Show();
        return true;
    }

    private static IntPtr FindRenderChild(IntPtr host)
    {
        IntPtr found = IntPtr.Zero;
        EnumChildWindows(host, (h, _) =>
        {
            var cn = new StringBuilder(128);
            GetClassName(h, cn, 128);
            var sb = new StringBuilder(128);
            GetWindowText(h, sb, 128);
            string cls = cn.ToString(), title = sb.ToString();
            if (title.Contains("TDDesk", StringComparison.OrdinalIgnoreCase) ||
                title.Contains("试卷", StringComparison.Ordinal) ||
                title.Contains("Render", StringComparison.OrdinalIgnoreCase) ||
                cls.Contains("TDDesk", StringComparison.OrdinalIgnoreCase))
            {
                found = h;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    private static void Follow(Wrapped w)
    {
        try
        {
            if (!IsWindow(w.Container) || !IsWindow(w.Host)) return;
            var f = Control.FromHandle(w.Container) as Form;
            if (f is null) return;
            var cs = f.ClientSize;
            SetWindowPos(w.Host, IntPtr.Zero, 0, 0, cs.Width, cs.Height,
                SWP_NOZORDER | SWP_NOACTIVATE);
            if (w.View != IntPtr.Zero && IsWindow(w.View))
                MoveWindow(w.View, 0, 0, cs.Width, cs.Height, true);
        }
        catch { }
    }

    /// <summary>解除包裹：把极域窗口还给桌面，并恢复原始样式/位置/父窗口。</summary>
    private static void Detach(Wrapped w)
    {
        try
        {
            SetParent(w.Host, IntPtr.Zero);
            SetWindowLongPtr(w.Host, GWL_STYLE, w.Style);
            SetWindowLongPtr(w.Host, GWL_EXSTYLE, w.ExStyle);
            SetWindowPos(w.Host, IntPtr.Zero, w.Rect.Left, w.Rect.Top,
                Math.Max(200, w.Rect.Right - w.Rect.Left), Math.Max(150, w.Rect.Bottom - w.Rect.Top),
                SWP_FRAMECHANGED | SWP_SHOWWINDOW | SWP_NOZORDER);
        }
        catch { }
    }

    /// <summary>还原全部包裹。返回恢复数。</summary>
    public static int RestoreAll()
    {
        int n = 0;
        foreach (var w in _list.ToList())
        {
            try
            {
                Detach(w);
                _containers.Remove(w.Container);
                var f = Control.FromHandle(w.Container) as Form;
                f?.Close();
                n++;
            }
            catch { }
        }
        _list.Clear();
        _containers.Clear();
        return n;
    }

    public static int SavedCount => _list.Count;
}

/// <summary>
/// 输入劫持（JiYuKiller 同源）：全局低级键鼠钩子。
/// 依据 `可窗口化安静` 的实现（_analysis\13 §2）：钩子必须 **每 500ms 卸载重装** 才能一直占住链头，
/// 否则被极域驱动层钩子抢先就永久失效；另外它有"吞"和"放行"两态，便于做"屏蔽但允许组合键"。
/// 用法：Start(mode)；GUI 守护定时器里周期调用 Reinstall() 自愈。
/// </summary>
public static class InputHijack
{
    public const int WH_KEYBOARD_LL = 13;
    public const int WH_MOUSE_LL = 14;

    public enum Mode
    {
        /// <summary>吞掉全部键盘/鼠标事件（教师端监控/遥控看到"无输入"）。</summary>
        Block = 0,
        /// <summary>占住链头但全部放行（用于抢占极域键鼠屏蔽，让本机键鼠恢复）。</summary>
        Allow = 1,
    }

    public delegate IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr SetWindowsHookEx(int idHook, HookProc lpfn, IntPtr hMod, uint dwThreadId);
    [DllImport("user32.dll")] private static extern bool UnhookWindowsHookEx(IntPtr hhk);
    [DllImport("user32.dll")] private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr GetModuleHandle(string? name);

    private static IntPtr _kb, _ms;
    private static HookProc? _kbProc, _msProc;
    private static Mode _mode = Mode.Block;

    public static bool Enabled => _kb != IntPtr.Zero || _ms != IntPtr.Zero;
    public static Mode Current => _mode;
    public static int ReinstallCount { get; private set; }

    public static bool Start(Mode mode = Mode.Block)
    {
        _mode = mode;
        if (Enabled) return true;
        try
        {
            _kbProc = KbHook; _msProc = MsHook;
            var mod = GetModuleHandle(null);
            _kb = SetWindowsHookEx(WH_KEYBOARD_LL, _kbProc, mod, 0);
            _ms = SetWindowsHookEx(WH_MOUSE_LL, _msProc, mod, 0);
            return _kb != IntPtr.Zero || _ms != IntPtr.Zero;
        }
        catch { return false; }
    }

    /// <summary>周期自愈：卸载后立即重装，保证自己始终在钩子链头（每 500ms 调一次）。</summary>
    public static void Reinstall()
    {
        if (!Enabled) return;
        var mode = _mode;
        Stop();
        Start(mode);
        ReinstallCount++;
    }

    public static void SetMode(Mode mode)
    {
        _mode = mode;
    }

    public static void Stop()
    {
        if (_kb != IntPtr.Zero) { UnhookWindowsHookEx(_kb); _kb = IntPtr.Zero; }
        if (_ms != IntPtr.Zero) { UnhookWindowsHookEx(_ms); _ms = IntPtr.Zero; }
        _kbProc = null; _msProc = null;
    }

    private static IntPtr KbHook(int nCode, IntPtr wParam, IntPtr lParam)
        => nCode < 0 ? CallNextHookEx(_kb, nCode, wParam, lParam)
                     : (_mode == Mode.Block ? (IntPtr)1 : CallNextHookEx(_kb, nCode, wParam, lParam));

    private static IntPtr MsHook(int nCode, IntPtr wParam, IntPtr lParam)
        => nCode < 0 ? CallNextHookEx(_ms, nCode, wParam, lParam)
                     : (_mode == Mode.Block ? (IntPtr)1 : CallNextHookEx(_ms, nCode, wParam, lParam));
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
