using JiYuKiller.Core.Crypto;
using JiYuKiller.Core.Defense;

namespace JiYuKiller.App;

/// <summary>机房小助手页：临时密码速查、真实用户密码读取/修改/重置、注册表残留一览。</summary>
public partial class MainForm
{
    private DateTimePicker _asDate = null!;
    private TextBox _asAscii = null!;
    private ListView _asOut = null!;
    private ListView _asKeys = null!;
    private TextBox _asPwdOut = null!;
    private TextBox _asPwdDetail = null!;
    private TextBox _asNewPwd = null!;
    private TextBox _asDictPath = null!;

    private TabPage BuildAssistantTab()
    {
        var page = new TabPage("⑥ 机房小助手");
        page.AutoScroll = true;

        var g1 = new GroupBox { Text = "临时密码速查（按机房小助手客户端版本区间，与②页助手子页签同源）", Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8) };
        var f1 = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = true };
        f1.Controls.Add(L("日期："));
        _asDate = new DateTimePicker { Format = DateTimePickerFormat.Short, Value = DateTime.Now, Width = 130 };
        f1.Controls.Add(_asDate);
        f1.Controls.Add(L("计算机名末位字符："));
        _asAscii = new TextBox { Text = "A", Width = 46 };
        f1.Controls.Add(_asAscii);
        f1.Controls.Add(B("计算", CalcAssistantPwd));
        f1.Controls.Add(B("用本机计算机名", () =>
        {
            var a = Jfglzs.GetMachineAscii();
            if (a == null) { Log("读取计算机名失败"); return; }
            _asAscii.Text = ((char)a.Value).ToString();
            CalcAssistantPwd();
            Log($"已取本机计算机名末位字符 '{(char)a.Value}'（ASCII={a.Value}），其余机器改用你自己的末位字符重算");
        }));
        _asOut = new ListView
        {
            View = View.Details, FullRowSelect = true, GridLines = true,
            Dock = DockStyle.Top, Height = 168, Font = new Font("Microsoft YaHei UI", 9F),
        };
        _asOut.Columns.Add("适用的机房小助手版本", 220);
        _asOut.Columns.Add("当日临时密码", 140);
        _asOut.Columns.Add("说明", 560);
        g1.Controls.Add(_asOut);   // 先加列表、再加输入行：输入行停靠在上
        g1.Controls.Add(f1);
        CalcAssistantPwd();        // 进页面即按今天算好，不用先点按钮

        var g2 = new GroupBox { Text = "用户密码（本机机房管理助手 10.2 · 权威校验 HKLM\\SOFTWARE\\zz · HKCU\\Software\\n 仅候选缓存）", Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8) };
        var f2 = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true };
        var r1 = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 2, 0, 2) };
        r1.Controls.Add(L("真实用户密码（zz 确认）："));
        _asPwdOut = new TextBox { Width = 280, ReadOnly = true, BackColor = Color.FromArgb(232, 245, 233), Font = new Font("Microsoft YaHei UI", 10F, FontStyle.Bold), Text = "（尚未读取）" };
        r1.Controls.Add(_asPwdOut);
        r1.Controls.Add(B("读取并校验当前密码", () => ReadAssistantRegistryPassword()));
        var r2 = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 2, 0, 2) };
        r2.Controls.Add(L("修改为自定义密码："));
        _asNewPwd = new TextBox { Width = 210, Text = AssistantPwdReset.DefaultPassword };
        r2.Controls.Add(_asNewPwd);
        r2.Controls.Add(B("修改密码并写入 zz+n", () => SetAssistantRegistryPassword(_asNewPwd.Text, "修改为自定义密码")));
        r2.Controls.Add(B("重置为 114514并写入 zz+n", () => SetAssistantRegistryPassword(AssistantPwdReset.DefaultPassword, "重置为 114514")));
        var r3 = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 2, 0, 2) };
        r3.Controls.Add(L("状态/zz/n："));
        _asPwdDetail = new TextBox { Width = 920, ReadOnly = true, BackColor = Color.WhiteSmoke };
        r3.Controls.Add(_asPwdDetail);
        var r4 = new FlowLayoutPanel { AutoSize = true, WrapContents = true, Margin = new Padding(0, 2, 0, 2) };
        r4.Controls.Add(L("字典文件（可选，UTF-8 每行一个）："));
        _asDictPath = new TextBox { Width = 320, Text = "" };
        r4.Controls.Add(_asDictPath);
        r4.Controls.Add(B("字典破解当前密码", CrackAssistantRegistryPassword));
        var r5 = new FlowLayoutPanel { AutoSize = true, WrapContents = true, Margin = new Padding(0, 2, 0, 2) };
        r5.Controls.Add(B("清理缓存/残留（保留实际密码）", () => { AssistantPwdReset.ClearAssistantRegistry(); Log("助手缓存 n、配置及自启动残留已清理；权威 zz 保留"); ReadAssistantRegistryPassword(); }));
        r5.Controls.Add(B("列出助手注册表键", ListAssistantKeys));
        r5.Controls.Add(B("还原自启动项", () => { var r = ProcessDefender.RestoreAutostarts(); Log($"已还原 {r.Count} 条自启动"); }));
        f2.Controls.Add(r1);
        f2.Controls.Add(r2);
        f2.Controls.Add(r3);
        f2.Controls.Add(r4);
        f2.Controls.Add(r5);
        g2.Controls.Add(f2);

        var g3 = new GroupBox { Text = "助手关键注册表值（zz = DES 密文的截短 MD5，决定退出校验；n = 可逆 DES 密文候选；Run = 自启动）", Dock = DockStyle.Fill, Padding = new Padding(8) };
        _asKeys = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, Font = new Font("Consolas", 9.5F) };
        _asKeys.Columns.Add("注册表路径", 640); _asKeys.Columns.Add("存在", 80); _asKeys.Columns.Add("值", 260);
        g3.Controls.Add(_asKeys);

        page.Controls.Add(g3);
        page.Controls.Add(g2);
        page.Controls.Add(g1);
        ListAssistantKeys();
        ReadAssistantRegistryPassword();
        return page;
    }

    private void CalcAssistantPwd()
    {
        var d = DateOnly.FromDateTime(_asDate.Value);
        int a = _asAscii.Text.Length > 0 ? _asAscii.Text[^1] : 65;
        _asOut.Items.Clear();
        foreach (var (formula, range, pwd) in Jfglzs.GenerateLabeled(d, a))
        {
            var it = new ListViewItem(range);
            it.SubItems.Add(pwd);
            it.SubItems.Add(formula switch
            {
                0 => "'8' + 7 位十进制（16×日偏移）",
                1 => "'8' + 7 位十进制（16×日偏移 +11）",
                2 => "十进制 y*789+m*123+d*456+111",
                3 => "同 v2 数值的八进制",
                4 => $"七进制 m*159+d*357+A*258，A={a} '{(char)a}'（仅本机）",
                _ => "",
            });
            _asOut.Items.Add(it);
        }
        Log($"助手临时密码（{d:yyyy-MM-dd}）：" + string.Join(" ｜ ", Jfglzs.GenerateLabeled(d, a).Select(x => $"{x.Range}={x.Password}")));
    }

    private void ListAssistantKeys()
    {
        _asKeys.Items.Clear();
        if (AssistantPwdReset.TryReadVerifier(out var verifier, out _))
            _asKeys.Items.Add(new ListViewItem(new[] { @"HKLM\SOFTWARE(64位) 值 zz", "是", verifier }));
        foreach (var p in TargetCatalog.AssistantRegPaths)
        {
            bool exists = false; string val = "";
            try
            {
                int idx = p.IndexOf('\\');
                var rootName = idx > 0 ? p[..idx] : "HKCU";
                var sub = idx > 0 ? p[(idx + 1)..] : p;
                var root = rootName.Equals("HKLM", StringComparison.OrdinalIgnoreCase)
                    ? Microsoft.Win32.Registry.LocalMachine : Microsoft.Win32.Registry.CurrentUser;
                using var k = root.OpenSubKey(sub);
                if (k != null)
                {
                    exists = true;
                    var names = k.GetValueNames();
                    if (names.Length > 0) val = string.Join("; ", names.Take(5).Select(n => $"{n}={k.GetValue(n)}"));
                }
            }
            catch { }
            _asKeys.Items.Add(new ListViewItem(new[] { p, exists ? "是" : "否", val }));
        }
        Log($"助手注册表键检查完成（{TargetCatalog.AssistantRegPaths.Length} 项）");
    }

    /// <summary>只读 zz/n：只有 n 的 DES 解密候选通过 zz 校验才确认为当前真实密码；陈旧缓存如实报告。</summary>
    private void ReadAssistantRegistryPassword()
    {
        bool ok = AssistantPwdReset.TryReadRegistryPassword(out _, out var password, out var message);
        _asPwdOut.Text = ok ? password : "未确认（见状态）";
        _asPwdDetail.Text = message;
        Log($"[助手密码] {(ok ? $"读取并校验成功，真实用户密码为：{password}" : "读取未确认：" + message)}");
    }

    private void CrackAssistantRegistryPassword()
    {
        var path = _asDictPath.Text.Trim();
        if (path.Length >= 2 && path[0] == '"' && path[^1] == '"') path = path[1..^1];
        bool ok = AssistantPwdReset.TryCrackRegistryPassword(path.Length == 0 ? null : path, out var password, out var message);
        _asPwdOut.Text = ok ? password : "未命中（见状态）";
        _asPwdDetail.Text = message;
        Log($"[助手密码] {(ok ? $"字典破解成功，当前真实密码为：{password}" : "字典破解未命中：" + message)}");
    }

    /// <summary>写权威 zz 与候选缓存 n 并回读确认；不是 UI 验收，提示重新打开助手在退出框实测。</summary>
    private void SetAssistantRegistryPassword(string newPassword, string action)
    {
        if (!AssistantPwdReset.TrySetRegistryPassword(newPassword, out var cipher, out var message))
        {
            _asPwdDetail.Text = message;
            Log($"[助手密码] {action}失败：{message}");
            return;
        }
        _asPwdOut.Text = newPassword;
        _asPwdDetail.Text = message;
        Log($"[助手密码] {action}写入完成：{message}");
        ListAssistantKeys();
    }
}
