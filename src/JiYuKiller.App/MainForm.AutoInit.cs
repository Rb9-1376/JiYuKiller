using JiYuKiller.Core.Defense;
using JiYuKiller.Core.Protocol;

namespace JiYuKiller.App;

/// <summary>
/// 启动自动初始化 + 常驻状态栏 + 托盘常驻。
/// 打开软件即：① 立即把已经存在的全屏广播/黑屏窗口窗口化；② 启动 1.5 秒周期的"全屏窗口化守护"，
/// 教师端再发全屏广播、机房小助手再推蓝屏/黑屏，都会被立刻还原成普通窗口；③ 底部状态栏常驻显示
/// 极域 / 机房小助手 / 传奇 三款目标软件的实时状态；④ 关闭或最小化窗口时收进托盘继续守护。
/// </summary>
public partial class MainForm
{
    // ---- 常驻状态栏（用 Panel+Label 实现，兼容 DrawToBitmap 快照与高 DPI）----
    private readonly Panel _statusPanel = new()
    {
        Dock = DockStyle.Bottom, Height = 34,
        BackColor = Color.FromArgb(245, 247, 250),
    };
    private readonly Label _stJiYu = StatusLabel("极域：检测中…");
    private readonly Label _stAssistant = StatusLabel("机房小助手：检测中…");
    private readonly Label _stLegend = StatusLabel("传奇：检测中…");
    private readonly Label _stGuard = StatusLabel("窗口化守护：开");
    private readonly Label _stScan = StatusLabel("扫描：空闲");

    private static Label StatusLabel(string text) => new()
    {
        Text = text, AutoSize = true, Padding = new Padding(8, 7, 8, 4),
        ForeColor = Color.FromArgb(60, 60, 60), BackColor = Color.Transparent,
    };

    private readonly System.Windows.Forms.Timer _statusTimer = new() { Interval = 2000 };
    private readonly System.Windows.Forms.Timer _guardTimer = new() { Interval = 500 };

    private bool _autoWindowize = true;
    private int _autoWindowizedCount;
    private bool _autoInitDone;
    private NotifyIcon? _tray;
    private bool _reallyExit;

    /// <summary>在构造函数末尾调用：挂状态栏、启动守护与状态刷新。</summary>
    private void InitAuto()
    {
        var bar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, WrapContents = false, AutoScroll = false,
            Padding = new Padding(2, 0, 2, 0), BackColor = Color.Transparent,
        };
        bar.Controls.AddRange(new Control[] { _stJiYu, Sep(), _stAssistant, Sep(), _stLegend, Sep(), _stGuard });
        var guardBtn = new Button
        {
            Text = "守护 开/关", AutoSize = true, Height = 26, Padding = new Padding(8, 2, 8, 2),
            FlatStyle = FlatStyle.System, Margin = new Padding(8, 3, 4, 2),
        };
        guardBtn.Click += (s, e) => ToggleAutoWindowize();
        bar.Controls.Add(guardBtn);

        // 扫描状态靠右
        var right = new Panel { Dock = DockStyle.Right, AutoSize = true, BackColor = Color.Transparent };
        right.Controls.Add(_stScan);
        _statusPanel.Controls.Add(right);
        _statusPanel.Controls.Add(bar);

        // 根容器用 TableLayoutPanel 固定"内容 + 34px 状态栏"，避免 Dock 顺序导致状态栏被内容盖住
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));
        if (_mainSplit != null)
        {
            Controls.Remove(_mainSplit);
            root.Controls.Add(_mainSplit, 0, 0);
        }
        root.Controls.Add(_statusPanel, 0, 1);
        Controls.Add(root);

        _statusTimer.Tick += (s, e) => RefreshStatus();
        _guardTimer.Tick += (s, e) => GuardSweep(silent: true);

        Shown += (s, e) => AutoInit();
        FormClosing += (s, e) =>
        {
            // 默认"关闭即最小化到托盘"，守护与状态栏继续在后台工作；从托盘菜单"退出"才真正结束
            if (!_reallyExit && e.CloseReason == CloseReason.UserClosing && _tray != null)
            {
                e.Cancel = true;
                HideToTray("已最小化到托盘，全屏窗口化守护仍在后台运行。");
                return;
            }
            _statusTimer.Stop();
            _guardTimer.Stop();
            ShutdownAll();
        };
    }

    private static Label Sep() => new()
    {
        Text = "│", AutoSize = true, Padding = new Padding(0, 7, 0, 4), ForeColor = Color.Gainsboro,
    };

    /// <summary>托盘常驻：关闭窗口 / 最小化 都不退出，守护继续生效。</summary>
    private void InitTray()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("显示主界面", null, (s, e) => ShowMain());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("窗口化守护 开/关", null, (s, e) => ToggleAutoWindowize());
        menu.Items.Add("切回原桌面（隐身桌面逃生）", null, (s, e) =>
        {
            var (_, msg) = JiYuKiller.Core.Defense.VirtualDesktop.SwitchBack();
            Log("托盘切回桌面：" + msg);
        });
        menu.Items.Add("停止全部引擎（假教师端/控制面/TFTP 等）", null, (s, e) => { ShutdownAll(); Log("已停止全部引擎（托盘菜单）"); });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("退出 JiYuKiller", null, (s, e) => ExitApp());

        _tray = new NotifyIcon
        {
            Icon = MainForm.AppIcon() ?? SystemIcons.Shield,
            Text = "JiYuKiller 机房工具箱 —— " + AuthorName,
            Visible = true,
            ContextMenuStrip = menu,
        };
        _tray.DoubleClick += (s, e) => ShowMain();
        _tray.BalloonTipTitle = "JiYuKiller";
        _tray.BalloonTipText = "已驻留托盘，全屏广播窗口化守护持续生效。双击托盘图标可恢复主界面。";

        // 最小化即收进托盘（状态栏与守护不停），配合"关闭即最小化"形成常驻
        Resize += (s, e) =>
        {
            if (WindowState == FormWindowState.Minimized && _tray != null)
                HideToTray("已收进托盘，全屏广播窗口化守护仍在后台运行。");
        };
    }

    private void HideToTray(string tip)
    {
        Hide();
        if (WindowState != FormWindowState.Normal) WindowState = FormWindowState.Normal;
        ShowInTaskbar = false;
        if (_tray != null)
        {
            _tray.Visible = true;
            try { _tray.ShowBalloonTip(2500, "JiYuKiller", tip, ToolTipIcon.Info); } catch { }
        }
    }

    private void ShowMain()
    {
        ShowInTaskbar = true;
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
        BringToFront();
    }

    private void ExitApp()
    {
        _reallyExit = true;
        if (_tray != null) { _tray.Visible = false; _tray.Dispose(); _tray = null; }
        _statusTimer.Stop();
        _guardTimer.Stop();
        ShutdownAll();
        Close();
        Application.Exit();
    }

    /// <summary>软件打开瞬间执行的一次性初始化。</summary>
    private void AutoInit()
    {
        if (_autoInitDone) return;
        _autoInitDone = true;

        Log("—— 自动初始化 ——");
        int n = GuardSweep(silent: true);
        Log(n > 0
            ? $"① 全屏广播窗口化：发现并还原 {n} 个全屏窗口（极域/机房小助手/传奇）"
            : "① 全屏广播窗口化：当前没有全屏广播窗口，已启动守护（1.5 秒轮询）");

        _guardTimer.Start();
        _statusTimer.Start();
        _stGuard.Text = "窗口化守护：开";
        Log("② 全屏窗口化守护已开启（教师端广播 / 机房小助手蓝屏 出现即被还原为窗口）");
        RefreshStatus();
        Log($"③ 常驻状态栏已上线（每 2 秒刷新）：{_stJiYu.Text} ｜ {_stAssistant.Text} ｜ {_stLegend.Text}");

        var procs = SafeProcessNames();
        bool hasStudent = procs.Any(p => p.Contains("StudentMain", StringComparison.OrdinalIgnoreCase));
        bool hasTeacher = procs.Any(p => p.Contains("TeacherMain", StringComparison.OrdinalIgnoreCase));
        if (hasStudent && !hasTeacher)
            Log("提示：本机检测到极域学生端，如需完全脱离教师控制可到 ⑤ 页开启「挂起模式（幽灵学生端）」。");
        if (hasTeacher)
            Log("提示：本机检测到极域教师端，④ 页可直接发起批量控制。");
        if (procs.Any(p => p.Contains("jfglz", StringComparison.OrdinalIgnoreCase)))
            Log("提示：本机检测到机房管理助手，⑥ 页可重置其密码或清理注册表残留。");
        Log("—— 初始化完成（窗口已可关闭到托盘常驻）——");
    }

    private void ToggleAutoWindowize()
    {
        _autoWindowize = !_autoWindowize;
        if (_autoWindowize) _guardTimer.Start(); else _guardTimer.Stop();
        _stGuard.Text = _autoWindowize ? "窗口化守护：开" : "窗口化守护：关";
        Log(_autoWindowize ? "全屏窗口化守护：已开启" : "全屏窗口化守护：已关闭");
    }

    /// <summary>扫一遍全屏广播/黑屏窗口并包裹窗口化，返回本次新包裹数；顺带做输入钩子自愈。</summary>
    private int GuardSweep(bool silent)
    {
        if (!_autoWindowize) return 0;
        int n = 0;
        try { n = BroadcastWindow.WindowizeAll(); } catch (Exception ex) { if (!silent) Log($"窗口化失败：{ex.Message}"); }
        if (n > 0)
        {
            _autoWindowizedCount += n;
            Log($"窗口化守护：新包裹 {n} 个全屏窗口（累计 {_autoWindowizedCount}，当前在管 {BroadcastWindow.SavedCount}）");
        }
        // 输入劫持自愈：每轮卸载重装，保持自己始终在钩子链头（可窗口化安静 的做法）
        try { if (InputHijack.Enabled) InputHijack.Reinstall(); } catch { }
        return n;
    }

    private static List<string> SafeProcessNames()
    {
        var list = new List<string>();
        try
        {
            foreach (var p in System.Diagnostics.Process.GetProcesses())
            {
                try { list.Add(p.ProcessName); } catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }
        return list;
    }

    /// <summary>刷新底部常驻状态（极域 / 机房小助手 / 传奇 三款目标软件 + 扫描/守护状态）。</summary>
    private void RefreshStatus()
    {
        var names = SafeProcessNames();
        // Process.ProcessName 不带 .exe，而 TargetCatalog 里的清单都带 .exe —— 两头都对齐再比，
        // 否则状态栏恒显示「未运行」（学生端实测缺陷：StudentMain.exe / jfglzs.exe 明明在跑却报未运行）。
        bool Has(IEnumerable<string> set) => names.Any(n => set.Contains(n, StringComparer.OrdinalIgnoreCase)
            || set.Contains(n + ".exe", StringComparer.OrdinalIgnoreCase));

        // 只认真正的教师端进程名；不能按 "Master" 子串判定 —— MasterHelper.exe 是学生端自保护组件，
        // 会把学生机误报成「教师端+学生端」（学生端实测 22:59 截图复现）。
        bool jyTeacher = Has(TargetCatalog.JiYuProcesses.Where(p => p.StartsWith("Teacher", StringComparison.OrdinalIgnoreCase)));
        bool jyStudent = Has(TargetCatalog.JiYuProcesses.Where(p => p.Contains("Student", StringComparison.OrdinalIgnoreCase)));
        bool jyAny = Has(TargetCatalog.JiYuProcesses);
        _stJiYu.Text = jyTeacher && jyStudent ? "极域：教师端+学生端"
            : jyTeacher ? "极域：教师端在线"
            : jyStudent ? (_ghost != null ? "极域：学生端(已挂起)" : "极域：学生端在线")
            : jyAny ? "极域：后台服务"
            : "极域：未运行";
        _stJiYu.ForeColor = jyAny ? Color.FromArgb(0, 110, 60) : Color.DimGray;

        // v3.7.1：真机 10.2 的桌面助手是 about.exe；只按名字清单判断会把已运行时状态误报为未运行。
        // 身份校验放在 TargetCatalog，避免把任意同名进程当成助手或加入按名查杀清单。
        bool asst = Has(TargetCatalog.AssistantProcesses) || TargetCatalog.IsAssistantGuiRunning();
        _stAssistant.Text = asst ? "机房小助手：运行中" : "机房小助手：未运行";
        _stAssistant.ForeColor = asst ? Color.FromArgb(180, 90, 0) : Color.DimGray;

        bool legend = Has(TargetCatalog.LegendProcesses);
        _stLegend.Text = legend ? "传奇：运行中" : "传奇：未运行";
        _stLegend.ForeColor = legend ? Color.FromArgb(120, 40, 160) : Color.DimGray;

        _stGuard.Text = _autoWindowize ? $"窗口化守护：开（已还原 {_autoWindowizedCount}）" : "窗口化守护：关";

        bool scanning = _scanCts != null && !_scanCts.IsCancellationRequested;
        _stScan.Text = scanning ? $"扫描：进行中（已发现 {_hosts.Count}）" : "扫描：空闲";
        _stScan.ForeColor = scanning ? Color.FromArgb(0, 110, 60) : Color.DimGray;
    }
}
