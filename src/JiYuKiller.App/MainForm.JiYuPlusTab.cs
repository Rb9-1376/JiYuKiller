using JiYuKiller.Core.Crypto;
using JiYuKiller.Core.Defense;
using JiYuKiller.Core.JiYu;
using JiYuKiller.Core.Net;

namespace JiYuKiller.App;

/// <summary>极域·增强页：JiYuTrainer 同源能力（分版本读密码 / 全屏广播窗口化 / 紧急热键 / 输入劫持 / 被动侦听）。</summary>
public partial class MainForm
{
    private ComboBox _jypVer = null!;
    private Label _jypPwdOut = null!;
    private ListView _jypWinList = null!;
    private Label _jypWinTip = null!;
    private CheckBox _jypHotkey = null!;
    private HotkeyHost? _hotkeyHost;
    private CheckBox _jypHijack = null!;
    private ListView _jypSniff = null!;

    private TabPage BuildJiYuPlusTab()
    {
        var page = new TabPage("⑤ 极域·增强");
        page.AutoScroll = true;

        // 区 1：分版本读取密码
        var g1 = new GroupBox { Text = "分版本读取极域密码（卸载/教师密码 + Knock 学生端口令）", Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8) };
        var f1 = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        _jypVer = new ComboBox { Width = 200, DropDownStyle = ComboBoxStyle.DropDownList };
        foreach (var v in JiYuVersions.All()) _jypVer.Items.Add(v);
        _jypVer.SelectedIndex = 0;
        f1.Controls.Add(L("版本："));
        f1.Controls.Add(_jypVer);
        f1.Controls.Add(B("一键读取（卸载 + Knock）", () =>
        {
            var v = (JiYuVersion)_jypVer.SelectedItem!;
            var hits = JiYuVersions.Read(v);
            if (hits.Count == 0) { _jypPwdOut.Text = $"（{JiYuVersions.Display(v)}）未找到密码"; Log($"极域[{JiYuVersions.Display(v)}] 未找到密码"); return; }
            _jypPwdOut.Text = string.Join("   |   ", hits.Select(h => $"{h.Version}: {h.Password} ({h.Detail})"));
            foreach (var h in hits) Log($"极域[{h.Version}] {h.Password} ← {h.Source}");
        }));
        _jypPwdOut = new Label { AutoSize = true, Padding = new Padding(4, 8, 0, 0), ForeColor = Color.DarkGreen };
        f1.Controls.Add(_jypPwdOut);
        g1.Controls.Add(f1);

        // 区 2：全屏广播窗口化
        var g2 = new GroupBox { Text = "全屏广播窗口化（教师端广播/锁屏时把窗口变成可移动的普通窗口）", Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8) };
        var f2 = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        f2.Controls.Add(B("扫描广播窗口", RefreshJypWindows));
        f2.Controls.Add(B("全部窗口化", () =>
        {
            var n = BroadcastWindow.WindowizeAll();
            Log($"本次新包裹 {n} 个广播/锁屏窗口（当前共 {BroadcastWindow.SavedCount} 个）");
            RefreshJypWindows();
            _jypWinTip.Text = $"本次新包裹 {n} 个窗口（当前共 {BroadcastWindow.SavedCount} 个）";
        }));
        f2.Controls.Add(B("还原窗口样式", () =>
        {
            var n = BroadcastWindow.RestoreAll();
            Log($"已还原 {n} 个窗口");
            RefreshJypWindows();
            _jypWinTip.Text = $"已还原 {n} 个窗口";
        }));
        f2.Controls.Add(_jypHotkey = new CheckBox { Text = "注册紧急热键 Ctrl+Shift+F11（窗口化）/ F12（还原）", AutoSize = true });
        f2.Controls.Add(_jypHijack = new CheckBox { Text = "输入劫持（拦截键盘鼠标底层事件，锁屏时自救）", AutoSize = true });
        g2.Controls.Add(f2);
        _jypWinTip = new Label { Dock = DockStyle.Top, AutoSize = true, ForeColor = Color.DimGray };
        _jypWinList = new ListView { Dock = DockStyle.Top, Height = 170, View = View.Details, FullRowSelect = true, Font = new Font("Consolas", 9.5F) };
        _jypWinList.Columns.Add("句柄", 100); _jypWinList.Columns.Add("进程", 120); _jypWinList.Columns.Add("类名", 180);
        _jypWinList.Columns.Add("标题", 300); _jypWinList.Columns.Add("尺寸", 100);
        g2.Controls.Add(_jypWinList);
        g2.Controls.Add(_jypWinTip);

        // 区 3：被动侦听
        var g3 = new GroupBox { Text = "在线劫持/被动识别：侦听教室广播（10 秒）标出教师机与在线学生机", Dock = DockStyle.Fill, Padding = new Padding(8) };
        var f3 = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = true };
        f3.Controls.Add(B("侦听（OONC/NANC）", async () =>
        {
            var r = await TeacherSniffer.SniffAsync(10, Log, CancellationToken.None);
            _jypSniff.Items.Clear();
            foreach (var ip in r.Teachers) _jypSniff.Items.Add(new ListViewItem(new[] { ip, "teacher ★" }));
            foreach (var ip in r.Students) _jypSniff.Items.Add(new ListViewItem(new[] { ip, "student" }));
            if (r.Teachers.Count == 0 && r.Students.Count == 0) Log("未侦听到广播：" + r.Note);
        }));
        _jypSniff = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, Font = new Font("Consolas", 9.5F) };
        _jypSniff.Columns.Add("IP", 200); _jypSniff.Columns.Add("角色", 140);
        g3.Controls.Add(_jypSniff);
        g3.Controls.Add(f3);

        // ── 挂起模式：教师端看到在线，但本机已脱离控制 ──
        var g4 = new GroupBox { Text = "挂起模式：教师端仍显示「本机在线」，但已无法被控制（幽灵学生端）", Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8) };
        var f4 = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        _ghostTeacherIp = new TextBox { Width = 160, PlaceholderText = "教师机 IP（必填）" };
        _ghostName = new TextBox { Width = 150, PlaceholderText = "计算机名（默认本机）" };
        _ghostBtn = B("启动挂起（伪在线 + 杀学生端）", () => StartGhost());
        f4.Controls.Add(L("教师机："));
        f4.Controls.Add(_ghostTeacherIp);
        f4.Controls.Add(L("计算机名："));
        f4.Controls.Add(_ghostName);
        f4.Controls.Add(_ghostBtn);
        f4.Controls.Add(B("停止挂起", StopGhost));
        f4.Controls.Add(B("仅伪在线（不杀进程）", () => StartGhost(killStudent: false)));
        var tip = new Label
        {
            AutoSize = false, Height = 46, Dock = DockStyle.Top, ForeColor = Color.DimGray,
            Text = "原理：学生端进程被杀 → 本机按极域协议持续伪造 NANC 上线宣告 + MESS 学生信息上报，" +
                   "教师端花名册里本机始终在线；因为真正的 StudentMain 不在，教师端下发的锁屏/关机/黑屏/远程控制无人执行。\r\n" +
                   "注意：需与教师机同网段且未被防火墙拦截；停止挂起后建议重新启动极域学生端以恢复正常受控状态。",
        };
        g4.Controls.Add(tip);
        g4.Controls.Add(f4);

        // 区 5：极域策略自检（31 项 Enable_*，来自真实教师端 TeacherMain.exe 字符串表）
        var g5 = new GroupBox { Text = "极域策略自检（31 项 Enable_* 开关：本机被限制了哪些）", Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8) };
        var f5 = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = true };
        _polList = new ListView
        {
            Dock = DockStyle.Top, Height = 220, View = View.Details, FullRowSelect = true, GridLines = true,
        };
        _polList.Columns.Add("分组", 80);
        _polList.Columns.Add("策略项", 180);
        _polList.Columns.Add("注册表键名", 200);
        _polList.Columns.Add("状态", 110);
        _polList.Columns.Add("证据", 520);
        f5.Controls.Add(B("扫描本机策略", ScanPolicies));
        f5.Controls.Add(B("复制清单", () => CopyPolicyList()));
        f5.Controls.Add(L("31 项来自真实教师端二进制（TeacherMain.exe → Enable_* 字符串表）"));
        g5.Controls.Add(_polList);
        g5.Controls.Add(f5);

        // 区 6：维护小工具（叠加显示 / 路径宏）
        var g6 = new GroupBox { Text = "维护小工具：叠加显示开关 + 远程命令路径宏", Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8) };
        var f6 = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = true };
        f6.Controls.Add(B("关闭叠加显示（去红框水印）", () => RunOverlay(false)));
        f6.Controls.Add(B("开启叠加显示", () => RunOverlay(true)));
        _macroBox = new TextBox { Width = 420, Text = "<SystemFilesDir>\\notepad.exe" };
        f6.Controls.Add(L("宏测试："));
        f6.Controls.Add(_macroBox);
        f6.Controls.Add(B("展开宏", () =>
            Log($"展开结果：{CommandMacros.Expand(_macroBox.Text.Trim())}")));
        var macroTip = new Label
        {
            AutoSize = false, Height = 40, Dock = DockStyle.Top, ForeColor = Color.DimGray,
            Text = "宏来自极域 RemoteCmd.ini：<SystemFilesDir> <WindowsDir> <TargetFilesDir> <程序文件目录> <公用文件目录>。" +
                   "叠加显示是极域画在屏幕最上层的红框/水印层（TDOvrSet.exe EnableOverlay|DisableOverlay），录屏取证前常需关掉。",
        };
        g6.Controls.Add(macroTip);
        g6.Controls.Add(f6);

        page.Controls.Add(g6);
        page.Controls.Add(g5);
        page.Controls.Add(g4);
        page.Controls.Add(g3);
        page.Controls.Add(g2);
        page.Controls.Add(g1);

        _jypHotkey.CheckedChanged += (s, e) =>
        {
            if (_jypHotkey.Checked) StartHotkeys();
            else StopHotkeys();
        };
        _jypHijack.CheckedChanged += (s, e) =>
        {
            if (_jypHijack.Checked)
                Log(InputHijack.Start(InputHijack.Mode.Block)
                    ? "输入劫持已开启（键盘鼠标底层事件被吞掉；每 500ms 自愈重挂）"
                    : "输入劫持开启失败（需要管理员权限/消息循环）");
            else { InputHijack.Stop(); Log("输入劫持已关闭"); }
        };
        return page;
    }

    /// <summary>扫描 31 项极域策略在本机的状态。</summary>
    private void ScanPolicies()
    {
        _polList.Items.Clear();
        List<PolicyState> list;
        try { list = PolicyScanner.Scan(Log); }
        catch (Exception ex) { Log($"策略扫描失败：{ex.Message}"); return; }
        foreach (var p in list)
        {
            var it = new ListViewItem(new[] { p.Group, p.Name, p.Id, p.State, p.Evidence });
            if (p.State == "已启用") it.ForeColor = Color.Firebrick;
            else if (p.State == "已禁用") it.ForeColor = Color.SeaGreen;
            else it.ForeColor = Color.Gray;
            _polList.Items.Add(it);
        }
        int hit = list.Count(x => x.State is "已启用" or "已禁用" or "文件命中" or "存在");
        Log($"策略自检：{hit}/{list.Count} 项在本机有配置（未发现配置 = 该版本未写注册表/本机没装）");
    }

    private void CopyPolicyList()
    {
        if (_polList.Items.Count == 0) { Log("先扫描一次再复制"); return; }
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("分组\t策略项\t键名\t状态\t证据");
        foreach (ListViewItem it in _polList.Items)
            sb.AppendLine(string.Join('\t', it.SubItems.Cast<ListViewItem.ListViewSubItem>().Select(s => s.Text)));
        try
        {
            Clipboard.SetText(sb.ToString());
            Log($"已复制 {_polList.Items.Count} 行到剪贴板");
        }
        catch (Exception ex) { Log($"复制失败：{ex.Message}"); }
    }

    /// <summary>开关极域叠加显示（TDOvrSet.exe）。</summary>
    private void RunOverlay(bool enable)
    {
        var (ok, msg) = OverlayTool.Run(enable);
        Log((ok ? "[叠加] " : "[叠加] 失败：") + msg);
        if (!ok) Log("提示：本机若未安装极域教师端组件则没有 TDOvrSet.exe；学生机可用「本机防御」页杀进程代替。");
    }

    private void RefreshJypWindows()    {
        _jypWinList.Items.Clear();
        foreach (var w in BroadcastWindow.FindCandidates())
            _jypWinList.Items.Add(new ListViewItem(new[] { $"0x{w.Hwnd.ToInt64():X}", w.ProcessName, w.ClassName, w.Title, $"{w.Width}x{w.Height}" }));
        _jypWinTip.Text = $"当前候选广播/全屏窗口 {_jypWinList.Items.Count} 个";
    }

    private void StartHotkeys()
    {
        try
        {
            _hotkeyHost = new HotkeyHost();
            _hotkeyHost.Pressed += id =>
            {
                if (id == 101) { var n = BroadcastWindow.WindowizeAll(); Log($"热键：窗口化 {n} 个窗口"); }
                else if (id == 102) { var n = BroadcastWindow.RestoreAll(); Log($"热键：还原 {n} 个窗口"); }
            };
            bool a = _hotkeyHost.Register(101, HotkeyHost.MOD_CONTROL | HotkeyHost.MOD_SHIFT, 0x7A); // F11
            bool b = _hotkeyHost.Register(102, HotkeyHost.MOD_CONTROL | HotkeyHost.MOD_SHIFT, 0x7B); // F12
            Log(a && b ? "紧急热键已注册：Ctrl+Shift+F11 窗口化 / Ctrl+Shift+F12 还原" : "热键注册失败（可能被占用）");
        }
        catch (Exception ex) { Log("热键注册异常：" + ex.Message); }
    }

    private void StopHotkeys()
    {
        _hotkeyHost?.Dispose();
        _hotkeyHost = null;
        Log("紧急热键已注销");
    }

    private void StopJiYuPlus()
    {
        if (_hotkeyHost != null) { _hotkeyHost.Dispose(); _hotkeyHost = null; }
        InputHijack.Stop();
        BroadcastWindow.RestoreAll();
        StopGhost();
    }

    // ===== 挂起模式（幽灵学生端）=====

    private void StartGhost(bool killStudent = true)
    {
        var tip = _ghostTeacherIp.Text.Trim();
        if (!System.Net.IPAddress.TryParse(tip, out _))
        {
            Log("挂起模式：请先填写正确的教师机 IP");
            return;
        }
        StopGhost();
        var name = _ghostName.Text.Trim();
        _ghost = new JiYuGhostStudent(tip, string.IsNullOrEmpty(name) ? null : name);
        _ghost.OnLog += Log;
        _ghost.Start();
        if (killStudent)
        {
            int n = ProcessDefender.KillByNames(TargetCatalog.JiYuProcesses);
            Log($"挂起模式：已终止极域学生端相关进程 {n} 个（教师端仍会看到本机在线）");
        }
        _ghostBtn.Text = "挂起中（点击重启用）";
    }

    private void StopGhost()
    {
        if (_ghost == null) return;
        _ghost.OnLog -= Log;
        _ghost.Dispose();
        _ghost = null;
        if (_ghostBtn != null) _ghostBtn.Text = "启动挂起（伪在线 + 杀学生端）";
    }

    private JiYuGhostStudent? _ghost;
    private ListView _polList = null!;
    private TextBox _macroBox = null!;
    private TextBox _ghostTeacherIp = null!;
    private TextBox _ghostName = null!;
    private Button _ghostBtn = null!;
}
