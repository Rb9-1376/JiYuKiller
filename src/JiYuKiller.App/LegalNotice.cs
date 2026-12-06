using System.Drawing;
using System.Text;
using Microsoft.Win32;

namespace JiYuKiller.App;

/// <summary>
/// 启动时的「授权使用声明」。每次程序版本升级后首次运行会再弹一次，必须勾选同意才能继续；
/// 任何时候都可以从 ⑬ 关于页重新打开查看。
/// </summary>
internal sealed class LegalNotice : Form
{
    private const string RegPath = @"Software\JiYuKiller";
    private const string RegValue = "LegalAccepted";
    private const string NoticeVersion = "2.9";

    private readonly CheckBox _agree;
    private readonly Button _ok;

    internal LegalNotice()
    {
        Text = "免责声明 —— JiYuKiller 机房工具箱（作者 Rb9-1376）";
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(760, 620);
        MinimumSize = new Size(700, 560);
        BackColor = Color.White;
        Font = new Font("Microsoft YaHei UI", 9.5F);
        Icon = MainForm.AppIcon() ?? SystemIcons.Shield;

        var title = new Label
        {
            Text = "⚠  免责声明：本软件仅供学习交流与技术研究，禁止任何非法用途",
            Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft,
            Font = new Font("Microsoft YaHei UI", 12F, FontStyle.Bold),
            ForeColor = Color.FromArgb(160, 30, 30),
            BackColor = Color.FromArgb(255, 246, 240),
            Padding = new Padding(14, 0, 0, 0),
        };

        var body = new RichTextBox
        {
            Dock = DockStyle.Fill, ReadOnly = true, BorderStyle = BorderStyle.None,
            BackColor = Color.White, Font = new Font("Microsoft YaHei UI", 9.5F),
            DetectUrls = false, ScrollBars = RichTextBoxScrollBars.Vertical,
        };
        body.Text = BuildText();

        _agree = new CheckBox
        {
            Text = "我已阅读并理解上述免责声明，承诺仅用于学习交流 / 教学研究 / 自有设备运维。",
            AutoSize = false, Dock = DockStyle.Fill, Padding = new Padding(12, 0, 12, 0),
            TextAlign = ContentAlignment.MiddleLeft,
            ForeColor = Color.FromArgb(40, 60, 80),
        };
        _agree.CheckedChanged += (s, e) => _ok.Enabled = _agree.Checked;

        var bar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(10, 8, 14, 8), BackColor = Color.FromArgb(247, 249, 252),
        };
        _ok = new Button
        {
            Text = "同意并继续", AutoSize = true, MinimumSize = new Size(130, 34), Enabled = false,
            DialogResult = DialogResult.OK, BackColor = Color.FromArgb(0, 120, 212), ForeColor = Color.White,
            FlatStyle = FlatStyle.Flat, Margin = new Padding(6, 4, 0, 4),
        };
        _ok.FlatAppearance.BorderSize = 0;
        var no = new Button
        {
            Text = "不同意，退出", AutoSize = true, MinimumSize = new Size(120, 34),
            DialogResult = DialogResult.Cancel, Margin = new Padding(6, 4, 6, 4),
        };
        bar.Controls.Add(_ok);
        bar.Controls.Add(no);

        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 58));
        root.Controls.Add(title, 0, 0);
        root.Controls.Add(_agree, 0, 1);
        root.Controls.Add(body, 0, 2);
        root.Controls.Add(bar, 0, 3);
        Controls.Add(root);
        AcceptButton = _ok;
        CancelButton = no;
    }
    private static string BuildText()
    {
        var sb = new StringBuilder();
        sb.AppendLine("※ 免责声明（请先读这一段）");
        sb.AppendLine("  本软件仅供【学习交流 / 技术研究 / 网络安全教学 / 自有设备运维自检】使用，不提供任何形式的担保，也不对使用后果负责。严禁用于入侵、控制、干扰他人电脑与网络，严禁用于考试作弊、牟利、报复或任何违法用途。如果你不同意下列任一条款，请立即关闭本窗口并删除本软件。");
        sb.AppendLine();
        sb.AppendLine("一、总则");
        sb.AppendLine("  本软件（JiYuKiller 机房工具箱，作者 Rb9-1376）是面向网络安全教学与机房运维自检的研究型工具，包含对极域电子教室、机房管理助手、传奇电子教室、联想智能云教室等软件的协议分析、本机限制解除、弱口令自检、局域网扫描与批量管理能力。软件的每一项功能都对应一种合法的「运维/教学」场景，也只能在这些场景下使用。");
        sb.AppendLine();
        sb.AppendLine("二、允许的使用场景（须同时满足「已获授权」这一前提）");
        sb.AppendLine("  1. 本人拥有完全管理权限的设备（自己的电脑、自己负责的机房）；");
        sb.AppendLine("  2. 已取得书面授权（学校/单位盖章的测试授权书、渗透测试委托书、课程实验任务书）的机房与网络；");
        sb.AppendLine("  3. 网络安全课程、CTF、攻防演练、实验室靶场等明确授权的教学研究环境；");
        sb.AppendLine("  4. 机房管理员对自有设备做批量运维、故障处置、安全自查。");
        sb.AppendLine();
        sb.AppendLine("三、明确禁止的使用方式（无论是否属于上述环境）");
        sb.AppendLine("  1. 未经授权扫描、探测、控制他人的电脑、机房、校园网或任何第三方网络；");
        sb.AppendLine("  2. 冒用教师身份向学生机发送关机、锁屏、黑屏、弹窗、命令等指令，干扰正常教学秩序；");
        sb.AppendLine("  3. 在他人设备上投放、安装、驻留任何程序（Agent、后门、锁屏替换等）；");
        sb.AppendLine("  4. 远程查看他人屏幕、记录键鼠、窃取文件、限速断网等侵犯他人隐私与财产的行为；");
        sb.AppendLine("  5. 用于考试作弊、成绩篡改、恶意破坏、商业竞争、敲诈勒索、报复他人；");
        sb.AppendLine("  6. 将本软件或其衍生工具出售、出租、发布到公开渠道用于上述目的。");
        sb.AppendLine();
        sb.AppendLine("四、法律风险提示（仅作事实提示）");
        sb.AppendLine("  未经授权侵入、干扰他人计算机信息系统，可能触犯《中华人民共和国刑法》第二百八十五条、第二百八十六条、第二百八十六条之一；违反《网络安全法》第二十七条的，还将承担行政责任；造成他人损失的，依《民法典》承担民事赔偿责任。是否「授权」以书面凭证为准，仅有口头许可的，请补书面确认。");
        sb.AppendLine();
        sb.AppendLine("五、责任划分");
        sb.AppendLine("  本软件按「现状」提供，不附带任何明示或默示担保。使用者的每一次扫描、发包、投放、关机操作，其合法性由使用者自行判断并承担全部责任；作者 Rb9-1376 不对任何误用、滥用或由此产生的直接、间接损失承担责任。如不同意本条款，请立即关闭并删除本软件。");
        sb.AppendLine();
        sb.AppendLine("六、数据与隐私");
        sb.AppendLine("  本软件不联网上传任何数据、不内置遥测、不收集个人信息；配置、日志、抓包结果、逆向报告全部保存在本机工作目录。使用「抓包/侦听/扫描」功能时，请自行确保不采集与授权范围无关的他人数据。");
        sb.AppendLine();
        sb.AppendLine("七、授权凭证与留痕");
        sb.AppendLine("  建议在实施前留存：授权书/委托书扫描件、授权范围（网段与设备清单）、授权有效期、对接人联系方式；实施过程保留操作日志（本程序运行日志即可），以便事后审计与自证。");
        sb.AppendLine();
        sb.AppendLine("八、生效与撤销");
        sb.AppendLine("  勾选同意即表示你已阅读、理解并接受上述全部条款；授权到期、被撤回，或你不再具备相应管理权限时，应立即停止使用并卸载本软件。作者保留随时更新本声明的权利，版本升级后会再次提示确认。");
        sb.AppendLine();
        sb.AppendLine("九、版权声明（Copyright）");
        sb.AppendLine("  版权所有 © 2026 Rb9-1376，保留所有权利。本软件（JiYuKiller 机房工具箱）的全部源码、界面、文档与逆向分析报告，著作权均归作者 Rb9-1376 所有。未经作者书面许可，不得删除或修改本声明、不得去除界面与文档中的作者署名；不得将本软件或其衍生版本用于商业销售、付费分发、代做代装等营利行为；转载、二次开发或集成到其他工具时，须保留完整作者署名与本授权声明，并在显著位置注明「基于 JiYuKiller（作者 Rb9-1376）」。软件中引用的第三方开源项目（JiYuTrainer、Jiyu_udp_attack、MythwareToolkit、MythKit、MythwareTeacherVuln-2016 等）版权归各自作者所有，按其原许可证使用。");
        return sb.ToString();
    }

    /// <summary>每次启动都必须通过免责声明；返回 false 表示用户不同意，应退出程序。</summary>
    public static bool EnsureAgreed()
    {
        using var dlg = new LegalNotice();
        if (dlg.ShowDialog() != DialogResult.OK) return false;
        try
        {
            using var k = Registry.CurrentUser.CreateSubKey(RegPath);
            k?.SetValue(RegValue, NoticeVersion);
        }
        catch { }
        return true;
    }

    /// <summary>无条件弹出声明（⑬ 关于页的「查看授权声明」）。</summary>
    public static void ShowNotice()
    {
        using var dlg = new LegalNotice();
        dlg._agree.Checked = true;
        dlg.ShowDialog();
    }
}
