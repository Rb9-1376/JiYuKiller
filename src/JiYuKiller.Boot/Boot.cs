// JiYuKiller 引导器（.NET Framework 4.8 / C# 5 语法）
// 编译：csc /target:winexe /platform:anycpu /resource:payload.zip,payload.zip ...
// 产物为单个 exe：内嵌 payload.zip（app/agent/host 三套程序），运行时释放并用 dotnet 主机启动。
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Principal;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace JiYuKiller.Boot
{
    internal static class B
    {
        public const string AppName = "JiYuKiller 机房工具箱";
    public const string Version = "3.7.1";
        public const string PayloadRes = "payload.zip";
        public const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\JiYuKiller";

        /// <summary>以安装向导为默认模式（csc /define:SETUP）。</summary>
        public static bool IsSetupBuild
        {
            get
            {
#if SETUP
                return true;
#else
                return false;
#endif
            }
        }

        /// <summary>带独立 .NET 运行时的离线全量便携版（csc /define:SELFCONTENT）。</summary>
        public static bool IsSelfContainedBuild
        {
            get
            {
#if SELFCONTENT
                return true;
#else
                return false;
#endif
            }
        }

        [STAThread]
        public static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (Has(args, "--uninstall")) return Uninstall();
            if (Has(args, "--run")) return PortableRun(args);
            if (Has(args, "--launch")) return LaunchInstalled(args);
            if (Has(args, "--silent")) return SilentInstall();
            if (Has(args, "--install")) return Installer();
            return IsSetupBuild ? Installer() : PortableRun(args);
        }

        public static bool Has(string[] args, string flag)
        {
            for (int i = 0; i < args.Length; i++)
                if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        // ── payload ────────────────────────────────────────────────

        public static void ExtractPayload(string targetDir, ProgressCb cb)
        {
            Directory.CreateDirectory(targetDir);
            Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream(PayloadRes);
            if (s == null) throw new InvalidOperationException("安装包损坏：缺少内嵌 payload。");
            using (s)
            using (var zip = new ZipArchive(s, ZipArchiveMode.Read))
            {
                int total = zip.Entries.Count, i = 0;
                string root = Path.GetFullPath(targetDir);
                foreach (var e in zip.Entries)
                {
                    i++;
                    if (string.IsNullOrEmpty(e.Name)) continue;
                    string dest = Path.GetFullPath(Path.Combine(targetDir, e.FullName.Replace('/', '\\')));
                    if (!dest.StartsWith(root, StringComparison.OrdinalIgnoreCase)) continue;   // zip-slip
                    string dir = Path.GetDirectoryName(dest);
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    using (var src = e.Open())
                    using (var dst = File.Create(dest))
                        src.CopyTo(dst);
                    if (cb != null) cb(i * 100 / Math.Max(total, 1), "正在释放文件…");
                }
            }
        }

        public delegate void ProgressCb(int percent, string text);

        // ── 启动主程序（用 dotnet 主机，避免 apphost 位数限制）──────

        public static string FindDotnet()
        {
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string[] cand = new string[]
            {
                Path.Combine(pf, @"dotnet\dotnet.exe"),
                Path.Combine(pf86, @"dotnet\dotnet.exe"),
            };
            for (int i = 0; i < cand.Length; i++)
                if (File.Exists(cand[i])) return cand[i];

            string path = Environment.GetEnvironmentVariable("PATH");
            if (path != null)
            {
                string[] dirs = path.Split(';');
                for (int i = 0; i < dirs.Length; i++)
                {
                    if (dirs[i].Trim().Length == 0) continue;
                    string p = Path.Combine(dirs[i].Trim(), "dotnet.exe");
                    if (File.Exists(p)) return p;
                }
            }
            return null;
        }

        public static bool Launch(string baseDir, string dllRelPath, string[] extraArgs)
        {
#if SELFCONTENT
            // 全量便携版释放的是带独立运行时的单文件 App / Agent / Host。
            // 不查找机器上的 dotnet.exe，也不共用普通版的释放目录。
            string bundledExe = Path.Combine(baseDir, Path.ChangeExtension(dllRelPath, ".exe"));
            if (IsSelfContainedBuild && File.Exists(bundledExe))
            {
                var fullPsi = new ProcessStartInfo(bundledExe, ArgsToString(extraArgs));
                fullPsi.WorkingDirectory = Path.GetDirectoryName(bundledExe);
                fullPsi.UseShellExecute = false;
                Process.Start(fullPsi);
                return true;
            }
#endif
            string dotnet = FindDotnet();
            if (dotnet == null)
            {
                MessageBox.Show(
                    "未检测到 .NET 运行时。\r\n\r\n" +
                    "请先安装 .NET 10 Desktop Runtime（x64 或 x86，与系统一致）：\r\n\r\n" +
                    "    winget install Microsoft.DotNet.DesktopRuntime.10\r\n\r\n" +
                    "或访问 https://dotnet.microsoft.com/download/dotnet/10.0 下载安装后重试。",
                    AppName + " v" + Version, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }

            string dll = Path.Combine(baseDir, dllRelPath);
            if (!File.Exists(dll))
            {
                MessageBox.Show("找不到程序文件：\r\n" + dll, AppName, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return false;
            }

            var psi = new ProcessStartInfo(dotnet, Q(dll) + ArgsToString(extraArgs));
            psi.WorkingDirectory = Path.GetDirectoryName(dll);
            psi.UseShellExecute = false;
            // v3.4.1：dotnet.exe 是控制台宿主，若不置 CreateNoWindow，用户双击便携版后会先冒出两个黑窗
            // （引导器 cmd + dotnet 宿主控制台）。这里用 CREATE_NO_WINDOW 启动，只保留 WinForms 主界面。
            psi.CreateNoWindow = true;
            Process.Start(psi);
            return true;
        }

        public static string Q(string s) { return "\"" + s + "\""; }

        public static string ArgsToString(string[] args)
        {
            if (args == null || args.Length == 0) return "";
            var sb = new System.Text.StringBuilder();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (a == "--run" || a == "--install") continue;
                sb.Append(' ');
                if (a.IndexOf(' ') >= 0) sb.Append(Q(a)); else sb.Append(a);
            }
            return sb.ToString();
        }

        // ── 权限 ──────────────────────────────────────────────────

        public static bool IsAdmin()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        public static void SelfElevate(string arg)
        {
            var psi = new ProcessStartInfo(Application.ExecutablePath, arg);
            psi.UseShellExecute = true;
            psi.Verb = "runas";
            try { Process.Start(psi); } catch { }
        }

        public static string InstallRoot()
        {
            string env = Environment.GetEnvironmentVariable("JYK_INSTALL_DIR");
            if (!string.IsNullOrEmpty(env)) return env;

            string root = Environment.Is64BitProcess
                ? Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)
                : Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            return Path.Combine(root, "JiYuKiller");
        }

        public static string PortableDir()
        {
            string edition = Version;
#if SELFCONTENT
#if X64
            edition += "-full-x64";
#else
            edition += "-full-x86";
#endif
#endif
            string env = Environment.GetEnvironmentVariable("JYK_DATA_DIR");
            if (!string.IsNullOrEmpty(env)) return Path.Combine(env, "app\\" + edition);

            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                @"JiYuKiller\app\" + edition);
        }

        // ── 三种模式 ──────────────────────────────────────────────

        private static int PortableRun(string[] args)
        {
            string dir = PortableDir();
            string stamp = Path.Combine(dir, ".ready");

            if (!File.Exists(stamp))
            {
                using (var f = new ProgressForm("正在准备便携版（首次运行需释放文件）…"))
                {
                    f.Show();
                    Application.DoEvents();
                    try
                    {
                        ExtractPayload(dir, delegate (int p, string t) { f.Set(p, t); });
                        File.WriteAllText(stamp, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
                    }
                    catch (Exception ex)
                    {
                        f.Hide();
                        MessageBox.Show("解压失败：" + ex.Message + "\r\n\r\n目标目录：" + dir +
                            "\r\n如果该目录被占用，请先关闭正在运行的 JiYuKiller。",
                            AppName, MessageBoxButtons.OK, MessageBoxIcon.Error);
                        return 1;
                    }
                    f.Hide();
                }
            }

            return Launch(dir, @"App\JiYuKiller.App.dll", args) ? 0 : 2;
        }

        /// <summary>静默安装（无界面，便于批量部署与自动化测试）：--install --silent</summary>
        private static int SilentInstall()
        {
            try
            {
                Ops.Install(InstallRoot(), true, true, false, null);
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("install failed: " + ex.Message);
                return 3;
            }
        }

        /// <summary>已安装目录内启动（快捷方式用 --launch）。</summary>
        private static int LaunchInstalled(string[] args)
        {
            string dir = Path.GetDirectoryName(Application.ExecutablePath);
            if (!string.IsNullOrEmpty(dir)) return Launch(dir, @"App\JiYuKiller.App.dll", args) ? 0 : 2;
            return 2;
        }

        private static int Installer()
        {
            Application.Run(new SetupForm());
            return 0;
        }

        private static int Uninstall()
        {
            Application.Run(new UninstallForm());
            return 0;
        }
    }

    /// <summary>极简进度窗（便携模式释放文件时用）。</summary>
    internal sealed class ProgressForm : Form
    {
        private readonly ProgressBar _bar;
        private readonly Label _lbl;

        public ProgressForm(string title)
        {
            Text = B.AppName + " v" + B.Version;
            ClientSize = new Size(420, 110);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterScreen;
            MaximizeBox = false; MinimizeBox = false;
            ControlBox = false;
            BackColor = Color.White;

            _lbl = new Label();
            _lbl.Text = title;
            _lbl.AutoSize = false;
            _lbl.SetBounds(16, 14, 388, 22);
            Controls.Add(_lbl);

            _bar = new ProgressBar();
            _bar.SetBounds(16, 44, 388, 20);
            _bar.Minimum = 0; _bar.Maximum = 100;
            Controls.Add(_bar);

            var tip = new Label();
            tip.Text = "首次运行会把程序释放到：%LOCALAPPDATA%\\JiYuKiller";
            tip.ForeColor = Color.Gray;
            tip.AutoSize = false;
            tip.SetBounds(16, 72, 388, 20);
            Controls.Add(tip);
        }

        public void Set(int percent, string text)
        {
            if (percent >= 0) _bar.Value = Math.Min(100, percent);
            if (!string.IsNullOrEmpty(text)) _lbl.Text = text;
            Application.DoEvents();
        }
    }
}
