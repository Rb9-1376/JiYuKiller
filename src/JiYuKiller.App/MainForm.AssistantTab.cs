using JiYuKiller.Core.Crypto;
using JiYuKiller.Core.Defense;

namespace JiYuKiller.App;

/// <summary>机房小助手页：临时密码速查、重置/清理、注册表残留一览。</summary>
public partial class MainForm
{
    private DateTimePicker _asDate = null!;
    private TextBox _asAscii = null!;
    private ListView _asOut = null!;
    private ListView _asKeys = null!;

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

        var g2 = new GroupBox { Text = "账号接管（本机助手）", Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(8) };
        var f2 = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        f2.Controls.Add(B("重置助手用户密码（SHA256 114514+bfdshgs）", () => { AssistantPwdReset.ResetRegistry(); Log("助手用户密码已重置（SHA256 逻辑）"); }));
        f2.Controls.Add(B("清理助手注册表残留", () => { AssistantPwdReset.ClearAssistantRegistry(); Log("助手注册表残留已清理"); }));
        f2.Controls.Add(B("列出助手注册表键", ListAssistantKeys));
        f2.Controls.Add(B("还原自启动项", () => { var r = ProcessDefender.RestoreAutostarts(); Log($"已还原 {r.Count} 条自启动"); }));
        g2.Controls.Add(f2);

        var g3 = new GroupBox { Text = "助手在注册表中的关键键值（HKCU\\Software\\n = 用户密码哈希；Run 键自启动）", Dock = DockStyle.Fill, Padding = new Padding(8) };
        _asKeys = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, Font = new Font("Consolas", 9.5F) };
        _asKeys.Columns.Add("注册表路径", 640); _asKeys.Columns.Add("存在", 80); _asKeys.Columns.Add("值", 260);
        g3.Controls.Add(_asKeys);

        page.Controls.Add(g3);
        page.Controls.Add(g2);
        page.Controls.Add(g1);
        ListAssistantKeys();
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
}
