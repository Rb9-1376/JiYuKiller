using JiYuKiller.Core.Crypto;
using JiYuKiller.Core.Defense;

namespace JiYuKiller.App;

/// <summary>密码破解页：极域电子教室 / 机房小助手 / 传奇电子教室 / 联想云教室 四个子页签分开。</summary>
public partial class MainForm
{
    private TabPage BuildPwdTab()
    {
        var page = new TabPage("② 密码破解");
        var inner = new TabControl { Dock = DockStyle.Fill };
        inner.TabPages.Add(BuildJiYuPwdSub());       // 极域电子教室
        inner.TabPages.Add(BuildAssistantPwdSub());  // 机房小助手
        inner.TabPages.Add(BuildLegendPwdSub());     // 传奇电子教室
        inner.TabPages.Add(BuildLenovoPwdSub());     // 联想云教室
        page.Controls.Add(inner);
        return page;
    }

    // ================= 子页 1：极域电子教室 =================
    private ComboBox _jyVer = null!;
    private ListView _jyHits = null!;
    private Label _jyTip = null!;

    private TabPage BuildJiYuPwdSub()
    {
        var page = Tab("极域电子教室");
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = true };
        top.Controls.Add(L("版本："));
        _jyVer = new ComboBox { Width = 200, DropDownStyle = ComboBoxStyle.DropDownList };
        foreach (var v in JiYuVersions.All()) _jyVer.Items.Add(v);
        _jyVer.SelectedIndex = 0;
        top.Controls.Add(_jyVer);
        top.Controls.Add(B("读取极域密码（卸载/教师密码）", ReadJiYuAll));
        top.Controls.Add(B("读取 Knock 口令（学生端）", ReadJiYuKnock));
        _jyTip = new Label { AutoSize = true, ForeColor = Color.DimGray, Padding = new Padding(2, 8, 0, 0) };
        _jyTip.Text = "极域密码有两种存储：卸载/教师密码（UninstallPasswd，可明文或 Knock）与 Knock1 学生端口令。";
        top.Controls.Add(_jyTip);

        _jyHits = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, Font = new Font("Consolas", 9.5F) };
        _jyHits.Columns.Add("版本", 130); _jyHits.Columns.Add("密码", 180); _jyHits.Columns.Add("来源键", 300); _jyHits.Columns.Add("详情", 160);
        page.Controls.Add(_jyHits);
        page.Controls.Add(top);
        return page;
    }

    private void ReadJiYuAll()
    {
        _jyHits.Items.Clear();
        var v = (JiYuVersion)_jyVer.SelectedItem!;
        var hits = JiYuVersions.Read(v);
        if (hits.Count == 0) { Log($"极域密码（{JiYuVersions.Display(v)}）：未找到（本机未安装或版本选择不对）"); _jyTip.Text = "未找到密码：尝试切换版本或选择 Auto 全查。"; return; }
        foreach (var h in hits)
        {
            var it = new ListViewItem(h.Version);
            it.SubItems.Add(h.Password);
            it.SubItems.Add(h.Source);
            it.SubItems.Add(h.Detail);
            _jyHits.Items.Add(it);
            Log($"极域[{h.Version}] 密码={h.Password} 来源={h.Source} ({h.Detail})");
        }
        _jyTip.Text = $"共 {hits.Count} 条命中。";
    }

    private void ReadJiYuKnock()
    {
        var p = PasswordReader.ReadKnockPassword();
        Log(p == null ? "Knock 口令：未找到" : $"Knock 口令：{p}");
        if (p != null)
        {
            var it = new ListViewItem("Knock1");
            it.SubItems.Add(p);
            it.SubItems.Add(@"HKLM\Software\TopDomain\e-Learning Class\Student\Knock1");
            it.SubItems.Add("学生端口令");
            _jyHits.Items.Add(it);
        }
    }

    // ================= 子页 2：机房小助手 =================
    private DateTimePicker _jfDate = null!;
    private TextBox _jfAscii = null!;
    private TextBox _jfOut = null!;
    private ListView _jfMonth = null!;
    private ComboBox _jfVer = null!;

    private TabPage BuildAssistantPwdSub()
    {
        var page = Tab("机房小助手");
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = true };
        top.Controls.Add(L("客户端版本："));
        _jfVer = new ComboBox { Width = 240, DropDownStyle = ComboBoxStyle.DropDownList };
        _jfVer.Items.AddRange(new object[] { "v9.99+（随系统时间，0~8 点按前一天）", "旧版（用百度服务器日期，UTC）" });
        _jfVer.SelectedIndex = 0;
        top.Controls.Add(_jfVer);
        top.Controls.Add(L("日期："));
        _jfDate = new DateTimePicker { Format = DateTimePickerFormat.Short, Value = DateTime.Now, Width = 130 };
        top.Controls.Add(_jfDate);
        top.Controls.Add(L("计算机名末位字符(A)："));
        _jfAscii = new TextBox { Text = "A", Width = 46 };
        top.Controls.Add(_jfAscii);
        top.Controls.Add(B("计算五种临时密码", CalcJfPwd));
        top.Controls.Add(B("反解 v4 → 末位字符", ReverseJf));
        top.Controls.Add(B("生成本月密码表", FillJfMonth));
        top.Controls.Add(B("重置助手密码为114514（写权威 zz 与缓存 n）", () => SetAssistantRegistryPassword(AssistantPwdReset.DefaultPassword, "重置为 114514")));
        top.Controls.Add(B("清理助手注册表残留", () => { AssistantPwdReset.ClearAssistantRegistry(); Log("助手注册表残留已清理"); }));

        var body = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
        body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40));
        body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 60));
        _jfOut = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 10F), BackColor = Color.WhiteSmoke };
        _jfMonth = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
        _jfMonth.Columns.Add("日期", 60);
        foreach (var f in new[] { 0, 1, 2, 3, 4 })
            _jfMonth.Columns.Add(Jfglzs.VersionRange(f), 132);
        _jfMonth.Columns[5].Text = Jfglzs.VersionRange(4) + " (A)";
        body.Controls.Add(_jfOut, 0, 0);
        body.Controls.Add(_jfMonth, 1, 0);
        page.Controls.Add(body);
        page.Controls.Add(top);
        return page;
    }

    private void CalcJfPwd()
    {
        var d = DateOnly.FromDateTime(_jfDate.Value);
        int ascii = _jfAscii.Text.Length > 0 ? _jfAscii.Text[^1] : 65;
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"{d:yyyy-MM-dd} 机房小助手临时密码（按客户端版本区间）：");
        sb.AppendLine();
        foreach (var (formula, range, pwd) in Jfglzs.GenerateLabeled(d, ascii))
            sb.AppendLine($"  {range,-22} → {pwd}");
        sb.AppendLine();
        sb.AppendLine($"  注：最后一条（11.06 250926 及 12.x）用七进制，特征值 A={ascii}（'{(char)ascii}'），换机器需重算。");
        if (_jfVer.SelectedIndex == 1) sb.AppendLine("  注：旧版以百度 Date 头（UTC）取日，北京时间 0~8 点需减一天。");
        _jfOut.Text = sb.ToString();
        Log($"已计算 {d:yyyy-MM-dd} 临时密码（A={ascii}）：" + string.Join(" ｜ ", Jfglzs.GenerateLabeled(d, ascii).Select(x => $"{x.Range}={x.Password}")));
    }

    private void ReverseJf()
    {
        // 输出区最后一条就是 11.06(250926)+ / 12.x 的七进制密码
        var line = _jfOut.Text.Split('\n').LastOrDefault(l => l.Contains("→"));
        var codeText = line?.Split('→').LastOrDefault()?.Trim();
        if (!int.TryParse(codeText, out var code)) { Log("反解失败：请先点「计算」得到当日密码"); return; }
        var r = Jfglzs.ReverseV4Ascii(code.ToString(), DateOnly.FromDateTime(_jfDate.Value));
        Log(r == null ? "反解失败：超出有效范围" : $"反解 v4 {code} → 末位字符 ASCII={r}（{(char)r}）");
    }

    private void FillJfMonth()
    {
        var any = DateOnly.FromDateTime(_jfDate.Value);
        var first = new DateOnly(any.Year, any.Month, 1);
        int days = DateTime.DaysInMonth(any.Year, any.Month);
        int ascii = _jfAscii.Text.Length > 0 ? _jfAscii.Text[^1] : 65;
        _jfMonth.BeginUpdate();
        _jfMonth.Items.Clear();
        for (int i = 0; i < days; i++)
        {
            var d = first.AddDays(i);
            var it = new ListViewItem(d.ToString("MM-dd"));
            it.SubItems.Add(Jfglzs.Generate(0, d)); it.SubItems.Add(Jfglzs.Generate(1, d));
            it.SubItems.Add(Jfglzs.Generate(2, d)); it.SubItems.Add(Jfglzs.Generate(3, d)); it.SubItems.Add(Jfglzs.Generate(4, d, ascii));
            _jfMonth.Items.Add(it);
        }
        _jfMonth.EndUpdate();
        Log($"已生成 {any.Year}-{any.Month:00} 密码表（{days} 天，A={ascii}）");
    }

    // ================= 子页 3：传奇电子教室 =================
    private ListView _lgList = null!;
    private Label _lgTip = null!;

    private TabPage BuildLegendPwdSub()
    {
        var page = Tab("传奇电子教室");
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = true };
        top.Controls.Add(L("传奇电子教室（Mythware 系）口令探测：扫注册表 Legend/GtSoft/SECService 与安装目录配置文件。"));
        top.SetFlowBreak(top.Controls[^1], true);
        top.Controls.Add(B("扫描传奇口令", ScanLegend));
        top.Controls.Add(L("（无结果=本机未装传奇客户端，或口令由服务端保存）"));
        _lgList = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, Font = new Font("Consolas", 9.5F) };
        _lgList.Columns.Add("来源", 300); _lgList.Columns.Add("原始串", 240); _lgList.Columns.Add("解码结果", 220);
        _lgList.Columns.Add("方式", 110); _lgList.Columns.Add("评分", 60);
        _lgTip = new Label { Dock = DockStyle.Bottom, AutoSize = true, ForeColor = Color.DimGray };
        page.Controls.Add(_lgList);
        page.Controls.Add(_lgTip);
        page.Controls.Add(top);
        return page;
    }

    private void ScanLegend()
    {
        _lgList.Items.Clear();
        var list = LegendPassword.Scan(Log);
        foreach (var c in list)
        {
            var it = new ListViewItem(c.Source);
            it.SubItems.Add(c.Raw); it.SubItems.Add(c.Decoded); it.SubItems.Add(c.Method); it.SubItems.Add(c.Score.ToString());
            _lgList.Items.Add(it);
        }
        _lgTip.Text = list.Count == 0 ? "未发现传奇口令（本机可能未安装传奇电子教室）" : $"共 {list.Count} 条候选（按评分排序）";
        Log(_lgTip.Text);
    }

    // ================= 子页 4：联想云教室 =================
    private TextBox _lnDir = null!, _lnUser = null!, _lnNew = null!, _lnHex = null!;
    private Label _lnTip = null!;

    private TabPage BuildLenovoPwdSub()
    {
        var page = Tab("联想云教室");
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = true };
        top.Controls.Add(L("控制台目录："));
        _lnDir = new TextBox { Width = 420 };
        _lnDir.Text = LenovoPwd.FindConsoleDir() ?? "";
        top.Controls.Add(_lnDir);
        top.Controls.Add(B("自动定位", () => _lnDir.Text = LenovoPwd.FindConsoleDir() ?? _lnDir.Text));
        top.Controls.Add(B("读取管理员用户名", () =>
        {
            _lnUser.Text = LenovoPwd.ReadAdminUserName(_lnDir.Text);
            Log($"联想管理员用户名：{(_lnUser.Text.Length == 0 ? "未找到" : _lnUser.Text)}");
        }));
        top.SetFlowBreak(top.Controls[^1], true);
        top.Controls.Add(L("管理员用户名："));
        _lnUser = new TextBox { Width = 200, ReadOnly = true };
        top.Controls.Add(_lnUser);
        top.Controls.Add(L("新密码："));
        _lnNew = new TextBox { Width = 180 };
        top.Controls.Add(_lnNew);
        top.Controls.Add(B("生成密文（RSA-OAEP-SHA1）", () =>
        {
            try
            {
                _lnHex.Text = LenovoPwd.EncryptToHex(LenovoPwd.ReadSpkiKey(Path.Combine(_lnDir.Text, "wfbspubkey.bin")), _lnNew.Text);
                Log("联想密码密文已生成（复制到 wfpwd.bin 即可）");
            }
            catch (Exception ex) { Log("生成失败：" + ex.Message); }
        }));
        _lnTip = new Label { AutoSize = true, ForeColor = Color.DimGray, Padding = new Padding(2, 8, 0, 0) };
        _lnTip.Text = "wfspwd.bin 的密文由公钥 wfbspubkey.bin 加密（每个学生机都带公钥），因此可离线重置，但无法读回旧密码。";
        top.Controls.Add(_lnTip);
        top.SetFlowBreak(_lnTip, true);
        _lnHex = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9F) };
        page.Controls.Add(_lnHex);
        page.Controls.Add(top);
        return page;
    }
}
