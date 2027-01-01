using JiYuKiller.Core;
using JiYuKiller.Core.Crypto;
using JiYuKiller.Core.Defense;
using JiYuKiller.Core.JiYu;
using JiYuKiller.Core.Net;
using JiYuKiller.Core.Protocol;

namespace JiYuKiller.App;

public partial class MainForm : Form
{
    // 页签容器：隐藏原生页签条（1x1 无文字），由顶部自建导航按钮驱动，避免 Multiline 选中跳行缺陷
    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill, Appearance = TabAppearance.FlatButtons, Multiline = false, SizeMode = TabSizeMode.Fixed, ItemSize = new Size(1, 1) };
    private readonly FlowLayoutPanel _nav = new() { Dock = DockStyle.Top, AutoSize = false, Height = 86, WrapContents = true, Padding = new Padding(6, 6, 4, 6), BackColor = Color.FromArgb(236, 241, 247) };
    private readonly List<Button> _navBtns = new();
    private readonly TextBox _log = new() { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = Color.FromArgb(20, 20, 24), ForeColor = Color.FromArgb(200, 220, 200) };

    private static readonly Color NavSelected = Color.FromArgb(0, 120, 212);
    private static readonly Color NavNormal = Color.FromArgb(246, 249, 252);

    public static readonly string AppTitle = "JiYuKiller 机房工具箱 v" + (System.Reflection.Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "3.7.1") + " —— 反极域 · 密码 · 扫描 · 远控";
    public const string AuthorName = "Rb9-1376";

    /// <summary>命令行参数（--tab N / --snapshot path），用于界面自检与调试。</summary>
    public static string[] CmdArgs = Array.Empty<string>();

    private static string? ArgValue(string name)
    {
        for (int i = 0; i < CmdArgs.Length - 1; i++)
            if (string.Equals(CmdArgs[i], name, StringComparison.OrdinalIgnoreCase)) return CmdArgs[i + 1];
        return null;
    }

    /// <summary>从嵌入资源加载应用图标（dotnet 主机启动时进程图标是 dotnet.exe，必须显式设置）。</summary>
    public static Icon? AppIcon()
    {
        try
        {
            var asm = typeof(MainForm).Assembly;
            using var s = asm.GetManifestResourceStream("app.ico");
            if (s != null) return new Icon(s);
        }
        catch { }
        return null;
    }

    public MainForm()
    {
        Icon = AppIcon();
        Text = AppTitle;
        Width = 1280; Height = 820; MinimumSize = new Size(1100, 680);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Microsoft YaHei UI", 9.5F);

        _mainSplit = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 520 };
        var split = _mainSplit;
        var host = new Panel { Dock = DockStyle.Fill };
        host.Controls.Add(_tabs);
        host.Controls.Add(_nav);
        split.Panel1.Controls.Add(host);
        var logBox = new GroupBox { Dock = DockStyle.Fill, Text = "运行日志" };
        logBox.Controls.Add(_log);
        split.Panel2.Controls.Add(logBox);
        Controls.Add(split);

        AddPage(BuildDefenseTab());      // ①
        AddPage(BuildPwdTab());          // ②
        AddPage(BuildScanTab());         // ③
        AddPage(BuildJiYuTab());         // ④
        AddPage(BuildJiYuPlusTab());     // ⑤
        AddPage(BuildAssistantTab());    // ⑥
        AddPage(BuildMythTab());         // ⑦
        AddPage(BuildLenovoTab());       // ⑧
        AddPage(BuildTeacherVulnTab());  // ⑨
        AddPage(BuildTeacherCtrlTab());  // 教师机远控：内嵌 jya.exe 代理 + 实时屏幕/命令/广播
        AddPage(BuildDademainTab());     // ⑩
        AddPage(BuildAgentTab());        // ⑪
        AddPage(BuildToolboxTab());      // ⑫
        AddPage(BuildAboutTab());        // ⑬
        // 调试/截图辅助：--tab N（页签序号，0 起）或环境变量 JYK_START_TAB
        var startTab = ArgValue("--tab") ?? Environment.GetEnvironmentVariable("JYK_START_TAB");
        SelectPage(int.TryParse(startTab, out var st) && st >= 0 && st < _navBtns.Count ? st : 0);
        _nav.Resize += (s, e) => RecalcNav();
        RecalcNav();

        Log($"JiYuKiller 已启动（作者 {AuthorName}）。仅供授权的机房运维与教学测试环境使用。");
        InitAuto();                       // 常驻状态栏 + 启动自动初始化（窗口化守护等）
        InitTray();                       // 托盘常驻（关闭/最小化后仍在后台守护）

        // 自检辅助：--snapshot <png 路径>（或 JYK_SNAPSHOT）启动后把当前窗口画面存盘，用于界面回归检查
        var snap = ArgValue("--snapshot") ?? Environment.GetEnvironmentVariable("JYK_SNAPSHOT");
        if (!string.IsNullOrEmpty(snap))
        {
            Shown += (s, e) => BeginInvoke(new Action(() =>
            {
                try
                {
                    string? statusShot = null;
                    try
                    {
                        // 单独抓状态栏（DrawToBitmap 对嵌套容器渲染不稳定，用于确认状态栏自身是否正常）
                        var pc = _statusPanel.ClientSize;
                        if (pc.Width > 2 && pc.Height > 2)
                        {
                            using var sb = new Bitmap(pc.Width, pc.Height);
                            _statusPanel.DrawToBitmap(sb, new Rectangle(0, 0, pc.Width, pc.Height));
                            statusShot = snap + ".status.png";
                            sb.Save(statusShot, System.Drawing.Imaging.ImageFormat.Png);
                        }
                    }
                    catch (Exception ex) { Log($"状态栏快照失败：{ex.Message}"); }

                    using var bmp = new Bitmap(ClientSize.Width, ClientSize.Height);
                    DrawToBitmap(bmp, new Rectangle(0, 0, ClientSize.Width, ClientSize.Height));
                    bmp.Save(snap, System.Drawing.Imaging.ImageFormat.Png);
                    Log($"界面快照已保存：{snap}（状态栏 {(statusShot ?? "未捕获")}）");
                    try { System.IO.File.WriteAllText(snap + ".ok", $"{bmp.Width}x{bmp.Height}"); } catch { }
                }
                catch (Exception ex)
                {
                    Log($"界面快照失败：{ex.Message}");
                    try { System.IO.File.WriteAllText(snap + ".err", ex.ToString()); } catch { }
                }
            }));
        }
    }

    public void Log(string msg) => Ui(() => _log.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}"));

    public void Ui(Action act)
    {
        if (InvokeRequired) { try { BeginInvoke(act); } catch { } }
        else act();
    }

    private void ShutdownAll()
    {
        StopJiYu();
        StopJiYuPlus();
        StopAgent();
        StopWatchdog();
        StopScan();
        StopPxe();
    }

    // ================= 顶部导航（自建多排，避免 TabControl.Multiline 选中跳排） =================
    private void AddPage(TabPage page)
    {
        _tabs.TabPages.Add(page);
        int idx = _tabs.TabPages.Count - 1;
        string title = page.Text;
        page.Text = "";
        var btn = new Button
        {
            Text = title,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(12, 6, 12, 6),
            Margin = new Padding(2),
            MinimumSize = new Size(0, 34),
            Font = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Regular),
            FlatStyle = FlatStyle.Flat,
            BackColor = NavNormal,
            ForeColor = Color.FromArgb(40, 44, 52),
        };
        btn.FlatAppearance.BorderColor = Color.FromArgb(200, 210, 222);
        btn.Click += (s, e) => SelectPage(idx);
        _navBtns.Add(btn);
        _nav.Controls.Add(btn);
    }

    /// <summary>按当前宽度重算导航栏高度，保证多排按钮不被裁掉。</summary>
    private void RecalcNav()
    {
        if (_navBtns.Count == 0) return;
        int avail = Math.Max(240, _nav.ClientSize.Width - _nav.Padding.Horizontal - 4);
        int rowW = 0, rows = 1, rowH = 0;
        foreach (var b in _navBtns)
        {
            var pref = b.GetPreferredSize(Size.Empty);
            int w = pref.Width + b.Margin.Horizontal;
            if (rowH == 0) rowH = pref.Height + b.Margin.Vertical;
            if (rowW > 0 && rowW + w > avail) { rows++; rowW = w; }
            else rowW += w;
        }
        int target = rows * rowH + _nav.Padding.Vertical + 4;
        if (_nav.Height != target) _nav.Height = target;
    }

    private void SelectPage(int index)
    {
        if (index < 0 || index >= _tabs.TabPages.Count) return;
        _tabs.SelectedIndex = index;
        for (int i = 0; i < _navBtns.Count; i++)
        {
            bool on = i == index;
            _navBtns[i].BackColor = on ? NavSelected : NavNormal;
            _navBtns[i].ForeColor = on ? Color.White : Color.FromArgb(40, 44, 52);
            _navBtns[i].Font = new Font("Microsoft YaHei UI", 9.5F, on ? FontStyle.Bold : FontStyle.Regular);
        }
    }

    // ================= 通用控件助手 =================
    internal static Button Btn2(string text)
    {
        return new Button
        {
            Text = text,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(12, 6, 12, 6),
            Margin = new Padding(3),
            MinimumSize = new Size(0, 34),
            Font = new Font("Microsoft YaHei UI", 9.5F),
            TextAlign = ContentAlignment.MiddleCenter,
            FlatStyle = FlatStyle.System,
        };
    }

    internal static Button Btn2(string text, Action act)
    {
        var b = Btn2(text);
        b.Click += (_, _) => act();
        return b;
    }

    internal static Button B(string text, Action act)
    {
        var b = new Button
        {
            Text = text,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(14, 7, 14, 7),
            Margin = new Padding(3),
            MinimumSize = new Size(0, 36),
            Font = new Font("Microsoft YaHei UI", 9.5F),
            TextAlign = ContentAlignment.MiddleCenter,
            FlatStyle = FlatStyle.System,
        };
        b.Click += (s, e) => act();
        return b;
    }
    internal static Label L(string text) => new() { Text = text, AutoSize = true, Padding = new Padding(2, 8, 2, 0) };
    internal static TextBox T(string text, int width = 160) => new() { Text = text, Width = width, Height = 28 };

    public static TabPage Tab(string title)
    {
        var p = new TabPage(title) { Padding = new Padding(4) };
        p.AutoScroll = true;
        return p;
    }

    // ================= Tab1 本机防御 =================
    private CheckedListBox _procList = null!;
    private CheckBox _watchdogChk = null!;
    private CancellationTokenSource? _watchdogCts;

    private TabPage BuildDefenseTab()
    {
        var page = new TabPage("① 本机防御");
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = true };
        top.Controls.AddRange(new Control[]
        {
            B("一键解除（杀全部目标进程）", () =>
            {
                var killed = ProcessDefender.KillAllTargets();
                var autoRemoved = ProcessDefender.RemoveAutostarts();
                Log($"一键解除：终止 {killed.Count} 个进程，删除 {autoRemoved} 条自启动（可还原）");
                RefreshProcList();
            }),
            B("杀选中进程", () => { foreach (var name in _procList.CheckedItems.Cast<string>()) Log($"杀 {name}：{ProcessDefender.KillByName(name)} 个进程"); RefreshProcList(); }),
            B("刷新进程列表", RefreshProcList),
            B("还原被删除的自启动项", () =>
            {
                var restored = ProcessDefender.RestoreAutostarts();
                Log(restored.Count == 0 ? "没有可还原的备份" : $"已还原自启动项：{string.Join("、", restored)}");
            }),
            B("写入 hosts 屏蔽", () => Log(HostsBlocker.WriteBlock())),
            B("还原 hosts", () => Log(HostsBlocker.Restore())),
            B("SCLTK 一键系统恢复", () =>
            {
                var (c1, l1) = OsSettingsRepair.ClearAllIFEO();
                var (c2, l2) = OsSettingsRepair.RestoreOsPolicies();
                var (c3, l3) = OsSettingsRepair.EnableUsbStorage();
                Log($"SCLTK 恢复：IFEO {c1} 项、策略 {c2} 项、USB {c3} 项");
                foreach (var line in (l1 + l2 + l3).Split('\n', StringSplitOptions.RemoveEmptyEntries))
                    Log("  " + line.Trim());
            }),
            B("工具箱同款：解禁系统程序（10 项）", () =>
            {
                var (changed, log) = OsSettingsRepair.RestoreToolkitDefaults();
                Log($"解禁系统程序：改动 {changed} 项");
                foreach (var line in log.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                    Log("  " + line.Trim());
            }),
            _watchdogChk = new CheckBox { Text = "看门狗守护（每 2 秒循环杀目标）", AutoSize = true, Height = 30, TextAlign = ContentAlignment.MiddleLeft }
        });

        _procList = new CheckedListBox { Dock = DockStyle.Fill, Font = new Font("Consolas", 9.5F) };

        // 进阶解除（全部手法来自 _analysis\14 极域工具箱源码级还原 + _analysis\15 真实教师端逆向）
        var adv = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6, 0, 6, 4), WrapContents = true };
        adv.Controls.Add(new Label
        {
            Text = "进阶解除：",
            AutoSize = true,
            Height = 32,
            TextAlign = ContentAlignment.MiddleLeft,
            ForeColor = Color.FromArgb(40, 90, 160),
            Font = new Font("Microsoft YaHei UI", 9.5F, FontStyle.Bold),
            Margin = new Padding(2, 10, 4, 0),
        });
        adv.Controls.AddRange(new Control[]
        {
            B("逐线程强杀 StudentMain", () =>
            {
                var (ok, bad, log) = ProcessOps.KillByThreads("StudentMain");
                Log(ok + bad == 0 ? "没有找到 StudentMain 进程" : $"逐线程强杀：成功 {ok}，失败 {bad}；{log}");
                RefreshProcList();
            }),
            B("挂起极域", () =>
            {
                var (n, log) = ProcessOps.SetSuspendedByName("StudentMain", true);
                Log(n == 0 ? "没有找到 StudentMain 进程" : $"挂起 {n} 个；{log}");
            }),
            B("恢复极域", () =>
            {
                var (n, log) = ProcessOps.SetSuspendedByName("StudentMain", false);
                Log(n == 0 ? "没有找到 StudentMain 进程" : $"恢复 {n} 个；{log}");
            }),
            B("卸掉极域注入的 hook", () => { var (_, msg) = ProcessOps.UnloadJiYuHooks(); Log("卸载 hook：" + msg); }),
            B("TDNetFilter 解除限网", () => { var (_, msg) = ProcessOps.StopNetFilter(); Log("解除限网：" + msg); }),
            B("软解禁 U 盘（可逆）", () => { var (_, msg) = ProcessOps.UsbSoftUnlock(); Log("解禁 U 盘：" + msg); }),
            B("本窗口防截屏 开", () =>
            {
                var (_, msg) = ProcessOps.ExcludeFromCapture(Handle, true);
                Log("防截屏：" + msg);
            }),
            B("本窗口防截屏 关", () =>
            {
                var (_, msg) = ProcessOps.ExcludeFromCapture(Handle, false);
                Log("防截屏：" + msg);
            }),
            B("解除键鼠驱动锁（TDKeybd）", () => { var (_, msg) = ProcessOps.UnlockInputDriver(); Log("键鼠锁：" + msg); }),
            B("开启远程桌面", () => { var (_, msg) = RemoteDesktop.Enable(); Log("远程桌面：" + msg); }),
            B("关闭远程桌面", () => { var (_, msg) = RemoteDesktop.Disable(); Log("远程桌面：" + msg); }),
            B("进入隐身桌面", () =>
            {
                var (ok, msg) = VirtualDesktop.CreateAndSwitch("JYK_Stealth");
                Log("隐身桌面：" + msg + (ok ? "（托盘菜单或本页按钮可切回）" : ""));
            }),
            B("切回原桌面", () =>
            {
                var (ok, msg) = VirtualDesktop.SwitchBack();
                Log("切回桌面：" + msg + (ok ? "" : "（若已在原桌面，此为正常提示）"));
            }),
            B("杀「学生机房管理助手」随机名进程", () =>
            {
                var (killed, log) = AssistantRandomName.KillAll(null, Log);
                Log($"助手查杀：已杀 {killed} 个；{log}");
                RefreshProcList();
            }),
        });

        page.Controls.Add(_procList);
        page.Controls.Add(adv);
        page.Controls.Add(top);

        _watchdogChk.CheckedChanged += (s, e) => { if (_watchdogChk.Checked) StartWatchdog(); else StopWatchdog(); };
        RefreshProcList();
        return page;
    }

    private void RefreshProcList()
    {
        Ui(() =>
        {
            var checkedNames = _procList.CheckedItems.Cast<string>().ToHashSet();
            _procList.Items.Clear();
            foreach (var (name, kind) in ProcessDefender.ListRunningTargets())
                _procList.Items.Add($"{name,-24} [{kind}]", checkedNames.Contains(name));
            if (_procList.Items.Count == 0)
            {
                _procList.Items.Add("（当前没有发现极域/机房小助手/传奇/联想相关进程）");
                _procList.SetItemChecked(_procList.Items.Count - 1, false);
            }
        });
    }

    private void StartWatchdog()
    {
        _watchdogCts = new CancellationTokenSource();
        Log("看门狗已启动：每 2 秒检查一次目标进程");
        Task.Run(() => ProcessDefender.WatchdogAsync(2000, _watchdogCts.Token, names => Log($"看门狗：终止 {string.Join("、", names)}")));
    }

    private void StopWatchdog()
    {
        _watchdogCts?.Cancel();
        _watchdogCts = null;
        Log("看门狗已停止");
    }

    // ================= Tab3 局域网扫描 =================
    private TextBox _octet1 = null!, _octet2 = null!, _octet3 = null!, _rangeStart = null!, _rangeEnd = null!;
    private SplitContainer? _mainSplit;
    private ListView _hostList = null!;
    private Button? _scanBtn, _stopBtn;
    private CancellationTokenSource? _scanCts;
    private readonly Dictionary<string, HostInfo> _hosts = new();

    private TabPage BuildScanTab()
    {
        var page = new TabPage("③ 局域网扫描");
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = true };

        var ipFlow = new FlowLayoutPanel { AutoSize = true, WrapContents = true };
        var me = LanScanner.GetLocalIPv4s().FirstOrDefault();
        var mb = me?.GetAddressBytes();
        _octet1 = T(mb != null ? mb[0].ToString() : "192", 50); _octet2 = T(mb != null ? mb[1].ToString() : "168", 50); _octet3 = T(mb != null ? mb[2].ToString() : "1", 50);
        _rangeStart = T("", 40); _rangeStart.PlaceholderText = "__";
        _rangeEnd = T("", 40); _rangeEnd.PlaceholderText = "__";
        ipFlow.Controls.AddRange(new Control[]
        {
            L("网段（前三段自动，末段留空=__）："), _octet1, L("."), _octet2, L("."), _octet3, L("."), _rangeStart, L("-"), _rangeEnd,
        });
        top.Controls.Add(ipFlow);
        top.SetFlowBreak(ipFlow, true);
        top.Controls.AddRange(new Control[]
        {
            _scanBtn = B("扫描网段", () => _ = StartScan()),
            _stopBtn = B("停止", StopScan),
            B("被动侦听教师机（10 秒）", TeacherSniff),
            B("标记选中为教师机", () => MarkSelected(HostKind.Teacher)),
            B("标记选中为学生机", () => MarkSelected(HostKind.Student)),
            B("导出 CSV", ExportHosts),
            B("网络唤醒(WOL)", WakeSelected),
            B("SMB 弱口令扫描(选中/全部)", () => _ = SmbScanAsync(all: false)),
            B("▲ 最稳控制：弱口令→远程关机", () => _ = SmbKillAsync()),
            B("▲ 最稳控制：弱口令→投放 Agent", () => _ = SmbPushAgentAsync()),
            B("远程执行命令(已命中)", () => _ = SmbExecAsync()),
        });

        _hostList = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, Font = new Font("Consolas", 9.5F) };
        _hostList.Columns.Add("IP", 140); _hostList.Columns.Add("MAC", 160);
        _hostList.Columns.Add("主机名", 180); _hostList.Columns.Add("类型标识", 110); _hostList.Columns.Add("来源", 90);
        page.Controls.Add(_hostList);
        page.Controls.Add(top);
        return page;
    }

    private async Task StartScan()
    {
        StopScan();
        var scanCts = new CancellationTokenSource();
        _scanCts = scanCts;
        var ct = scanCts.Token;
        string p1 = _octet1.Text.Trim(), p2 = _octet2.Text.Trim(), p3 = _octet3.Text.Trim();
        string startText = _rangeStart.Text.Trim(), endText = _rangeEnd.Text.Trim();
        int start = int.TryParse(startText, out var s) ? s : 1;
        int end = int.TryParse(endText, out var e) ? e : 254;
        if (start < 1) start = 1; if (end > 254) end = 254;
        if (end < start) { (start, end) = (end, start); }
        if (p1.Length == 0 || p2.Length == 0 || p3.Length == 0) { Log("请填写网段前三段"); return; }
        string prefix = $"{p1}.{p2}.{p3}.";
        _hosts.Clear();
        Ui(() => { _hostList.Items.Clear(); if (_scanBtn != null) _scanBtn.Enabled = false; if (_stopBtn != null) _stopBtn.Enabled = true; });
        Log($"开始扫描 {prefix}{start}-{end} …（引擎 {LanScanner.EngineVersion}，并发 32）");

        var probes = new Dictionary<int, byte[]>
        {
            // 必须传合法的点分 IPv4：旧代码传空串会让 IpBytes 抛 FormatException，且构造语句在 try 之外，
            // StartScan 返回的 Task 被丢弃 → 界面永远停在“进行中（已发现 0）”，这正是真机扫描卡死的直接触发点。
            [4705] = JiYuPacket.BuildMessRequest(0x1, $"{prefix}{start}", 1),
            [7000] = new byte[] { 0x00, 0x01 },
        };
        try
        {
            // v3.5.1：扫描完全在后台执行，期间不回调 WinForms 控件（真机上槽的旧 onFound→BeginInvoke 路径会卡住界面）。
            // Task.Run 解开嵌套 Task；返回后由 WinForms 同步上下文一次更新表格，既无线程竞态也不依赖回调投递。
            var list = await Task.Run(() => LanScanner.ScanSubnetAsync(prefix, start, end, 128, probes, null, ct));
            foreach (var h in list) { _hosts[h.Ip.ToString()] = h; AddHostRow(h); }
            Log($"扫描完成：{list.Count} 台在线（末段范围 {start}-{end}）");
            if (list.Count > 0)
                Log("在线主机：" + string.Join(" ｜ ", list.OrderBy(h => h.Ip.GetAddressBytes()[^1])
                    .Select(h => $"{h.Ip} {h.Mac ?? "?"} {h.HostName ?? "?"}")));
        }
        catch (OperationCanceledException)
        {
            Log($"扫描已停止（已发现 {_hosts.Count} 台）");
        }
        catch (Exception ex) { Log($"扫描失败: {ex.Message}"); }
        finally
        {
            // 完成后释放/摘除扫描状态，状态栏才会从“进行中”回到“空闲”（此前只在点停止时清空，完成后永久显示进行中）。
            if (ReferenceEquals(_scanCts, scanCts)) _scanCts = null;
            scanCts.Dispose();
            Ui(() => { if (_scanBtn != null) _scanBtn.Enabled = true; if (_stopBtn != null) _stopBtn.Enabled = false; });
        }
    }

    private async void TeacherSniff()
    {
        var r = await TeacherSniffer.SniffAsync(10, Log, CancellationToken.None);
        if (r.Teachers.Count == 0 && r.Students.Count == 0) { Log("未侦听到极域广播：" + r.Note); return; }
        foreach (var ip in r.Students)
        {
            var h = new HostInfo(System.Net.IPAddress.Parse(ip), null, null, HostKind.Student);
            if (!_hosts.ContainsKey(ip)) { _hosts[ip] = h; AddHostRow(h); }
        }
        foreach (var ip in r.Teachers)
        {
            var h = new HostInfo(System.Net.IPAddress.Parse(ip), null, null, HostKind.Teacher);
            if (_hosts.TryGetValue(ip, out var old)) h = old with { Kind = HostKind.Teacher };
            _hosts[ip] = h;
            AddHostRow(h);
        }
        Log($"被动侦听命中：教师机 {r.Teachers.Count} 台、学生机 {r.Students.Count} 台");
    }

    private void AddHostRow(HostInfo h)
    {
        Ui(() =>
        {
            var existing = _hostList.Items.Cast<ListViewItem>().FirstOrDefault(i => i.Text == h.Ip.ToString());
            if (existing != null) { _hostList.Items.Remove(existing); _hostList.Items.Insert(0, BuildRow(h)); }
            else _hostList.Items.Add(BuildRow(h));
        });
    }

    private ListViewItem BuildRow(HostInfo h)
    {
        var item = new ListViewItem(h.Ip.ToString());
        item.SubItems.Add(h.Mac ?? "");
        item.SubItems.Add(h.HostName ?? "");
        item.SubItems.Add(KindText(h.Kind));
        item.SubItems.Add("在线");
        item.Tag = h;
        return item;
    }

    private static string KindText(HostKind k) => k == HostKind.Teacher ? "教师 ★" : k == HostKind.Student ? "学生" : "未知";

    private void StopScan() { _scanCts?.Cancel(); _scanCts = null; }

    private void MarkSelected(HostKind kind)
    {
        foreach (ListViewItem item in _hostList.SelectedItems)
        {
            var h = (HostInfo)item.Tag!;
            _hosts[h.Ip.ToString()] = h with { Kind = kind };
            item.SubItems[3].Text = KindText(kind);
            Log($"{h.Ip} 已标记为 {(kind == HostKind.Teacher ? "teacher（教师机）" : "student（学生机）")}");
        }
    }

    private void ExportHosts()
    {
        using var dlg = new SaveFileDialog { Filter = "CSV|*.csv", FileName = $"scan-{DateTime.Now:yyyyMMdd-HHmmss}.csv" };
        if (dlg.ShowDialog() != DialogResult.OK) return;
        System.IO.File.WriteAllLines(dlg.FileName,
            new[] { "IP,MAC,主机名,类型,来源" }
            .Concat(_hosts.Values.Select(h => $"{h.Ip},{h.Mac},{h.HostName},{KindText(h.Kind)},在线")));
        Log($"已导出 {dlg.FileName}");
    }

    private void WakeSelected()
    {
        foreach (ListViewItem item in _hostList.SelectedItems)
        {
            var h = (HostInfo)item.Tag!;
            var ok = MagicPacket.Wake(h.Ip, h.Mac);
            Log($"WOL {h.Ip} ({(h.Mac ?? "无MAC")})：{(ok ? "已发送" : "发送失败")}");
        }
    }

    // ================= Tab13 关于 =================
    private TabPage BuildAboutTab()
    {
        var page = new TabPage("⑬ 关于");
        var box = new GroupBox { Dock = DockStyle.Fill, Text = "关于 JiYuKiller", Padding = new Padding(16) };
        var tb = new RichTextBox
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            BackColor = Color.FromArgb(250, 250, 250),
            BorderStyle = BorderStyle.None,
            Font = new Font("Microsoft YaHei UI", 10F),
        };
        tb.Text =
            $"""
            JiYuKiller 机房工具箱
                版本：{System.Reflection.Assembly.GetExecutingAssembly().GetName().Version?.ToString(3)}(测试版 / Beta)
            作者：{AuthorName}

            ⚠ 授权使用声明（必读）
              本软件仅供「已获授权」的机房运维与网络安全教学测试环境使用。
              · 允许：本人拥有完全管理权限的设备；已取得书面授权的机房与网络；授权的课程实验、CTF、攻防靶场。
              · 禁止：未经授权扫描/控制他人电脑或网络；冒用教师身份干扰教学；向他人设备投放程序；
                      远程窥屏、窃取文件、断网限速；考试作弊、破坏、敲诈、商业竞争。
              · 责任：使用者自行判断每次操作的合法性与授权边界，并承担全部责任；作者 {AuthorName}
                      不对任何误用及其后果负责。
              · 法律提示：未经授权侵入/干扰他人计算机信息系统，可能触犯《刑法》第285、286、286条之一，
                      并违反《网络安全法》第27条；造成损失的依《民法典》承担赔偿。
              · 授权凭证：建议留存授权书/委托书、授权网段与设备清单、有效期、对接人；操作日志自行保留备查。
              · 数据：本软件不联网、不上传、不收集任何数据，全部结果只保存在本机。
              完整条款请点下方「查看授权使用声明」；如不同意，请立即关闭并删除本软件。

            覆盖的四款软件：
              · 极域电子教室（V4/2007/2009/2012/2015/2016/2020/2021/2022/ClassHub）：协议引擎、假教师端、屏幕流、教师机渗透（2016 堆溢出/2021 模式）、分版本密码读取
              · 机房小助手（v5/v7/v12/v13）：v0~v4 临时密码（正算/反解/月度表）、注册表密文、重置与残留清理
              · 传奇电子教室（Mythland 系，8.x~16.19/V1661）：Go agent 协议兼容控制面、口令探测、实包组件清单
              · 联想智能云教室（1.0~1.5）：RSA-OAEP-SHA1 密码离线重置、管理员用户名读取、SCLTK 系统恢复

            说明：
              1. 所有"解除控制"功能都提供了还原入口（自启动备份、hosts 备份、窗口样式备份）。
              2. 教师机渗透功能仅对极域 2016 豪华版 2.07.0.13488 有效（2021 版需切换 4988 端口模式）。
              3. 请只在自己的机房或获得授权的测试环境中使用。

            详细使用方法请点击下方「打开详细帮助」按钮（内置图文手册）。
            """;
        box.Controls.Add(tb);
        var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(4) };
        bar.Controls.Add(B("⚠ 查看授权使用声明", () => LegalNotice.ShowNotice()));
        bar.Controls.Add(B("打开详细帮助（独立窗口）", () => new HelpForm().ShowDialog(this)));
        bar.Controls.Add(B("查看测试报告（tests/last-run.txt）", () =>
        {
            var p = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "tests", "last-run.txt");
            if (File.Exists(p)) new HelpForm(p).ShowDialog(this); else Log("未找到测试报告文件：" + p);
        }));
        box.Controls.Add(bar);
        page.Controls.Add(box);
        return page;
    }
}
