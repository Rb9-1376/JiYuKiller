// JiYuKiller 安装向导 / 卸载窗口（.NET Framework 4.8 / C# 5）
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Windows.Forms;

namespace JiYuKiller.Boot
{
    internal sealed class SetupForm : Form
    {
        private readonly TextBox _dir;
        private readonly CheckBox _desk, _menu, _auto;
        private readonly ProgressBar _bar;
        private readonly Label _status;
        private readonly Button _go, _cancel;

        public SetupForm()
        {
            Text = B.AppName + " v" + B.Version + " —— 安装程序（测试版）";
            ClientSize = new Size(660, 430);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.White;
            Font = new Font("Microsoft YaHei UI", 9F);

            var head = new Panel();
            head.SetBounds(0, 0, 660, 76);
            head.BackColor = Color.FromArgb(0, 120, 212);
            head.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
            var t1 = new Label();
            t1.Text = "JiYuKiller 机房工具箱";
            t1.ForeColor = Color.White;
            t1.Font = new Font("Microsoft YaHei UI", 16F, FontStyle.Bold);
            t1.AutoSize = true;
            t1.Location = new Point(20, 12);
            head.Controls.Add(t1);
            var t2 = new Label();
            t2.Text = "v" + B.Version + " 测试版 · 反极域 · 密码 · 扫描 · 远控 · 作者 Rb9-1376";
            t2.ForeColor = Color.FromArgb(228, 240, 255);
            t2.AutoSize = true;
            t2.Location = new Point(22, 46);
            head.Controls.Add(t2);
            Controls.Add(head);

            var lbDir = new Label();
            lbDir.Text = "安装目录：";
            lbDir.AutoSize = true;
            lbDir.Location = new Point(22, 104);
            Controls.Add(lbDir);

            _dir = new TextBox();
            _dir.Text = B.InstallRoot();
            _dir.SetBounds(104, 101, 424, 26);
            Controls.Add(_dir);

            var browse = new Button();
            browse.Text = "浏览…";
            browse.SetBounds(536, 99, 96, 30);
            browse.Click += delegate
            {
                using (var f = new FolderBrowserDialog())
                {
                    f.SelectedPath = _dir.Text;
                    f.Description = "选择安装目录";
                    if (f.ShowDialog(this) == DialogResult.OK) _dir.Text = f.SelectedPath;
                }
            };
            Controls.Add(browse);

            _menu = new CheckBox();
            _menu.Text = "创建开始菜单快捷方式";
            _menu.Checked = true;
            _menu.AutoSize = true;
            _menu.Location = new Point(106, 146);
            Controls.Add(_menu);

            _desk = new CheckBox();
            _desk.Text = "创建桌面快捷方式";
            _desk.Checked = true;
            _desk.AutoSize = true;
            _desk.Location = new Point(106, 176);
            Controls.Add(_desk);

            _auto = new CheckBox();
            _auto.Text = "开机自动启动（托盘常驻守护）";
            _auto.AutoSize = true;
            _auto.Location = new Point(106, 206);
            Controls.Add(_auto);

            var tip = new Label();
            tip.Text = "提示：安装需要管理员权限；主程序为框架依赖版，目标机需已安装 .NET 10 Desktop Runtime\r\n" +
                       "（x64 或 x86，与系统位数一致）。Agent / Host 也会一并安装到 agent\\ 与 host\\ 目录。";
            tip.ForeColor = Color.FromArgb(96, 96, 96);
            tip.AutoSize = false;
            tip.SetBounds(22, 244, 612, 44);
            Controls.Add(tip);

            _bar = new ProgressBar();
            _bar.SetBounds(22, 300, 612, 18);
            _bar.Visible = false;
            Controls.Add(_bar);

            _status = new Label();
            _status.Text = "";
            _status.ForeColor = Color.FromArgb(64, 64, 64);
            _status.AutoSize = false;
            _status.SetBounds(22, 324, 612, 22);
            Controls.Add(_status);

            var bottom = new Panel();
            bottom.SetBounds(0, 360, 660, 70);
            bottom.BackColor = Color.FromArgb(248, 249, 251);
            bottom.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;

            _go = new Button();
            _go.Text = "开始安装";
            _go.SetBounds(414, 16, 120, 36);
            _go.BackColor = Color.FromArgb(0, 120, 212);
            _go.ForeColor = Color.White;
            _go.FlatStyle = FlatStyle.Flat;
            _go.FlatAppearance.BorderSize = 0;
            _go.Click += delegate { DoInstall(); };
            bottom.Controls.Add(_go);

            _cancel = new Button();
            _cancel.Text = "取消";
            _cancel.SetBounds(544, 16, 90, 36);
            _cancel.Click += delegate { Close(); };
            bottom.Controls.Add(_cancel);

            Controls.Add(bottom);
        }

        private void DoInstall()
        {
            string dir = _dir.Text.Trim();
            if (dir.Length == 0)
            {
                MessageBox.Show(this, "请填写安装目录。", B.AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            if (!B.IsAdmin())
            {
                if (MessageBox.Show(this, "安装需要管理员权限。\r\n\r\n是否以管理员身份重新启动安装程序？",
                        B.AppName, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    B.SelfElevate("--install");
                    Close();
                }
                return;
            }

            _go.Enabled = false;
            _bar.Visible = true;
            _bar.Value = 0;
            _status.Text = "正在安装…";

            var th = new Thread(delegate ()
            {
                try
                {
                    Ops.Install(dir, _desk.Checked, _menu.Checked, _auto.Checked,
                        delegate (int p, string t)
                        {
                            if (IsDisposed) return;
                            BeginInvoke(new MethodInvoker(delegate
                            {
                                _bar.Value = Math.Min(100, Math.Max(0, p));
                                _status.Text = t;
                            }));
                        });

                    if (IsDisposed) return;
                    BeginInvoke(new MethodInvoker(delegate { Done(dir); }));
                }
                catch (Exception ex)
                {
                    if (IsDisposed) return;
                    BeginInvoke(new MethodInvoker(delegate
                    {
                        _status.Text = "安装失败。";
                        MessageBox.Show(this, "安装失败：\r\n" + ex.Message, B.AppName,
                            MessageBoxButtons.OK, MessageBoxIcon.Error);
                        _go.Enabled = true;
                    }));
                }
            });
            th.IsBackground = true;
            th.Start();
        }

        private void Done(string dir)
        {
            _status.Text = "安装完成。";
            if (Environment.GetEnvironmentVariable("JYK_TEST_SILENT") == "1") { Close(); return; }
            DialogResult r = MessageBox.Show(this,
                "安装完成！\r\n\r\n安装目录：" + dir + "\r\n\r\n是否立即启动 JiYuKiller？",
                B.AppName, MessageBoxButtons.YesNo, MessageBoxIcon.Information);
            if (r == DialogResult.Yes)
            {
                string exe = Path.Combine(dir, "JiYuKiller.exe");
                if (File.Exists(exe))
                {
                    var psi = new ProcessStartInfo(exe, "--run");
                    psi.UseShellExecute = true;
                    try { Process.Start(psi); } catch { }
                }
                else
                {
                    B.Launch(dir, @"App\JiYuKiller.App.dll", new string[0]);
                }
            }
            Close();
        }
    }

    internal sealed class UninstallForm : Form
    {
        public UninstallForm()
        {
            Text = B.AppName + " —— 卸载";
            ClientSize = new Size(480, 220);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.White;
            Font = new Font("Microsoft YaHei UI", 9F);

            var l1 = new Label();
            l1.Text = "确定要卸载 JiYuKiller 机房工具箱吗？";
            l1.Font = new Font("Microsoft YaHei UI", 11F, FontStyle.Bold);
            l1.AutoSize = true;
            l1.Location = new Point(22, 22);
            Controls.Add(l1);

            var l2 = new Label();
            l2.Text = "将删除程序文件、快捷方式与卸载登记项。";
            l2.ForeColor = Color.Gray;
            l2.AutoSize = true;
            l2.Location = new Point(24, 54);
            Controls.Add(l2);

            var keep = new CheckBox();
            keep.Text = "保留便携版缓存（%LOCALAPPDATA%\\JiYuKiller）";
            keep.AutoSize = true;
            keep.Location = new Point(24, 84);
            Controls.Add(keep);

            var ok = new Button();
            ok.Text = "卸载";
            ok.SetBounds(244, 150, 100, 36);
            ok.BackColor = Color.FromArgb(196, 43, 28);
            ok.ForeColor = Color.White;
            ok.FlatStyle = FlatStyle.Flat;
            ok.FlatAppearance.BorderSize = 0;
            ok.Click += delegate
            {
                if (!B.IsAdmin())
                {
                    if (MessageBox.Show(this, "卸载需要管理员权限，是否提升？", B.AppName,
                            MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                    {
                        B.SelfElevate("--uninstall");
                        Close();
                    }
                    return;
                }
                try
                {
                    Ops.Uninstall(keep.Checked);
                    MessageBox.Show(this, "卸载完成。", B.AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, "卸载过程中出现问题：\r\n" + ex.Message, B.AppName,
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                Close();
            };
            Controls.Add(ok);

            var cancel = new Button();
            cancel.Text = "取消";
            cancel.SetBounds(356, 150, 90, 36);
            cancel.Click += delegate { Close(); };
            Controls.Add(cancel);
        }
    }
}
