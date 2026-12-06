// 第九页签：联想/传奇/助手 —— 密码重置与系统恢复
using JiYuKiller.Core.Crypto;
using JiYuKiller.Core.Defense;

namespace JiYuKiller.App;

public partial class MainForm
{
    private TextBox lenovoDir = null!, lenovoNewPwd = null!;

    private TabPage BuildLenovoTab()
    {
        var tab = new TabPage("联想/传奇/助手") { ToolTipText = "联想云教室密码重置(RSA-OAEP-SHA1)、机房助手密码重置、SCLTK 系统恢复" };
        var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Padding = new Padding(8) };

        // 联想云教室控制台密码
        flow.Controls.Add(Box("联想智能云教室 —— 控制台密码离线重置（wfpwd.bin / wfbspubkey.bin）", new Control[]
        {
            new Label { Text = "安装目录（客户端，含 wfbspubkey.bin）：", AutoSize = true },
            lenovoDir = new TextBox { Text = @"C:\Program Files (x86)\Lenovo\联想智能云教室客户端", Width = 560 },
            new Label { Text = "新管理员密码：", AutoSize = true },
            lenovoNewPwd = new TextBox { Text = "JiYuTest@2026", Width = 220 },
            Btn("重置密码（写 wfpwd.bin）", () => LenovoReset()),
            Btn("读取当前密文（前 32 字符）", () =>
            {
                var cur = LenovoPwd.ReadCurrent(lenovoDir.Text.Trim());
                Log($"[联想] 当前 wfpwd.bin: {(cur.Length == 0 ? "(无)" : cur.Length + " 字符, 前 32: " + cur[..Math.Min(32, cur.Length)])}");
            }),
        }));

        // 机房小助手
        flow.Controls.Add(Box("机房小助手 —— 密码重置与残留清理", new Control[]
        {
            Btn("重置助手密码（SHA256(114514+bfdshgs) 写 HKCU\\Software\\n）", () =>
            {
                AssistantPwdReset.ResetRegistry();
                Log($"[助手] 密码已重置为 114514（哈希 {AssistantPwdReset.ComputeResetHash()}）");
            }),
            Btn("清理助手注册表残留（n/jfglzs/8 个 Run 键）", () =>
            {
                AssistantPwdReset.ClearAssistantRegistry();
                Log("[助手] 注册表残留已清理");
            }),
        }));

        // SCLTK 系统恢复
        flow.Controls.Add(Box("SCLTK 系统恢复（restore_os_settings 同款）", new Control[]
        {
            Btn("清空 IFEO 镜像劫持（全部 Debugger 值）", () =>
            {
                var (n, l) = OsSettingsRepair.ClearAllIFEO();
                Log($"[恢复] IFEO 清理 {n} 项。{l}");
            }),
            Btn("恢复系统策略（删策略键/DisableSR/ShowTaskViewButton/热键屏蔽）", () =>
            {
                var (n, l) = OsSettingsRepair.RestoreOsPolicies();
                Log($"[恢复] 策略恢复 {n} 项。{l}");
            }),
            Btn("启用 USB 存储（USBSTOR Start=3）", () =>
            {
                var (n, l) = OsSettingsRepair.EnableUsbStorage();
                Log($"[恢复] USB 存储启用 {n} 项。{l}");
            }),
            Btn("一键全部恢复", () =>
            {
                var (n1, l1) = OsSettingsRepair.ClearAllIFEO();
                var (n2, l2) = OsSettingsRepair.RestoreOsPolicies();
                var (n3, l3) = OsSettingsRepair.EnableUsbStorage();
                Log($"[恢复] IFEO {n1} + 策略 {n2} + USB {n3} 项完成。{l1} {l2} {l3}");
            }),
        }));

        // 服务禁用清单展示
        flow.Controls.Add(Box("预置服务/进程指纹（信息）", new Control[]
        {
            new Label
            {
                Text = $"极域服务: {string.Join(", ", TargetCatalog.Services.JiYu)}\n" +
                       $"联想服务: {string.Join(", ", TargetCatalog.Services.Lenovo)}\n" +
                       $"传奇服务: {string.Join(", ", TargetCatalog.Services.Legend)}\n" +
                       $"助手服务: {string.Join(", ", TargetCatalog.Services.Assistant)}\n" +
                       $"助手 Run 键: {string.Join(", ", TargetCatalog.AssistantRegPaths)}\n" +
                       $"联想进程 {TargetCatalog.LenovoProcesses.Length} 个 / 传奇进程 {TargetCatalog.LegendProcesses.Length} 个（见防御页杀进程）",
                AutoSize = true, MaximumSize = new Size(900, 0), Margin = new Padding(0, 8, 0, 8),
            },
        }));

        tab.Controls.Add(flow);
        return tab;
    }

    private void LenovoReset()
    {
        var dir = lenovoDir.Text.Trim();
        var pwd = lenovoNewPwd.Text;
        if (pwd.Length == 0) { Log("[联想] 新密码为空"); return; }
        try
        {
            var ok = LenovoPwd.ResetPassword(dir, pwd);
            Log(ok ? $"[联想] 密码已写入 {Path.Combine(dir, "wfpwd.bin")}（重启联想控制台后生效）"
                   : $"[联想] 失败：目录内没有 wfbspubkey.bin（请核对 {dir}）");
        }
        catch (Exception ex) { Log($"[联想] 失败: {ex.Message}"); }
    }
}
