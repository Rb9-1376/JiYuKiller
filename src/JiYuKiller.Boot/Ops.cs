// JiYuKiller 安装/卸载逻辑（.NET Framework 4.8 / C# 5）
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;
using Microsoft.Win32;

namespace JiYuKiller.Boot
{
    internal static class Ops
    {
        public static string StartMenuLnk()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "JiYuKiller.lnk");
        }

        public static string DesktopLnk()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "JiYuKiller.lnk");
        }

        public static string StartupLnk()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Startup), "JiYuKiller.lnk");
        }

        public static void Install(string dir, bool desktop, bool startMenu, bool autoStart, B.ProgressCb cb)
        {
            if (cb != null) cb(4, "准备安装目录…");
            Directory.CreateDirectory(dir);

            if (cb != null) cb(10, "释放程序文件…");
            B.ExtractPayload(dir, delegate (int p, string t)
            {
                if (cb != null) cb(10 + p * 62 / 100, "释放程序文件…");
            });

            if (cb != null) cb(76, "安装启动器…");
            string self = Application.ExecutablePath;
            string launcher = Path.Combine(dir, "JiYuKiller.exe");
            try
            {
                if (!string.Equals(Path.GetFullPath(self), Path.GetFullPath(launcher), StringComparison.OrdinalIgnoreCase))
                    File.Copy(self, launcher, true);
            }
            catch { }

            if (cb != null) cb(84, "创建快捷方式…");
            if (startMenu) Shortcut.Create(StartMenuLnk(), launcher, "--launch", dir);
            if (desktop) Shortcut.Create(DesktopLnk(), launcher, "--launch", dir);
            if (autoStart) Shortcut.Create(StartupLnk(), launcher, "--launch", dir);
            else TryDelete(StartupLnk());

            if (cb != null) cb(90, "写入卸载信息…");
            WriteUninstall(dir, launcher);

            if (cb != null) cb(95, "登记防火墙规则…");
            Firewall(dir, true);

            if (cb != null) cb(100, "安装完成");
        }

        public static void Uninstall(bool keepData)
        {
            string dir = B.InstallRoot();
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(B.UninstallKey))
                {
                    if (k != null && k.GetValue("InstallLocation") is string)
                    {
                        string s = (string)k.GetValue("InstallLocation");
                        if (!string.IsNullOrEmpty(s) && Directory.Exists(s)) dir = s;
                    }
                }
            }
            catch { }

            TryDelete(StartMenuLnk());
            TryDelete(DesktopLnk());
            TryDelete(StartupLnk());
            Firewall(dir, false);

            try { Registry.LocalMachine.DeleteSubKeyTree(B.UninstallKey); } catch { }

            if (!keepData)
                try { if (Directory.Exists(B.PortableDir())) Directory.Delete(B.PortableDir(), true); } catch { }

            try
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
            catch (Exception ex)
            {
                MessageBox.Show("部分文件未能删除（可能仍在使用中）：\r\n" + ex.Message +
                    "\r\n\r\n目录：" + dir, B.AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private static void WriteUninstall(string dir, string exe)
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.CreateSubKey(B.UninstallKey))
                {
                    k.SetValue("DisplayName", B.AppName + " v" + B.Version + "（测试版）");
                    k.SetValue("DisplayVersion", B.Version);
                    k.SetValue("Publisher", "Rb9-1376");
                    k.SetValue("DisplayIcon", exe);
                    k.SetValue("InstallLocation", dir);
                    k.SetValue("UninstallString", "\"" + exe + "\" --uninstall");
                    k.SetValue("QuietUninstallString", "\"" + exe + "\" --uninstall");
                    k.SetValue("NoModify", 1, RegistryValueKind.DWord);
                    k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
                    k.SetValue("EstimatedSize", EstimateKb(dir), RegistryValueKind.DWord);
                }
            }
            catch
            {
                // 无管理员权限时静默跳过（不影响程序安装，仅缺少“添加/删除程序”条目）
            }
        }

        private static int EstimateKb(string dir)
        {
            try
            {
                long sum = 0;
                foreach (string f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories))
                    sum += new FileInfo(f).Length;
                long kb = sum / 1024;
                return kb > int.MaxValue ? int.MaxValue : (int)kb;
            }
            catch { return 0; }
        }

        private static void TryDelete(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }

        private static void Firewall(string dir, bool add)
        {
            try
            {
                string app = Path.Combine(dir, @"App\JiYuKiller.App.dll");
                string args = add
                    ? "advfirewall firewall add rule name=\"JiYuKiller\" dir=in action=allow program=\"" + app + "\" enable=yes profile=private,domain"
                    : "advfirewall firewall delete rule name=\"JiYuKiller\"";
                var psi = new ProcessStartInfo("netsh", args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                using (var p = Process.Start(psi)) { if (p != null) p.WaitForExit(4000); }
            }
            catch { }
        }
    }

    /// <summary>用 WScript.Shell 建快捷方式（免 COM 引用）。</summary>
    internal static class Shortcut
    {
        public static void Create(string lnk, string target, string args, string workDir)
        {
            try
            {
                string d = Path.GetDirectoryName(lnk);
                if (!string.IsNullOrEmpty(d)) Directory.CreateDirectory(d);

                Type t = Type.GetTypeFromProgID("WScript.Shell");
                if (t == null) return;
                object shell = Activator.CreateInstance(t);
                object sc = t.InvokeMember("CreateShortcut", System.Reflection.BindingFlags.InvokeMethod,
                    null, shell, new object[] { lnk });

                Type st = sc.GetType();
                st.InvokeMember("TargetPath", System.Reflection.BindingFlags.SetProperty, null, sc, new object[] { target });
                st.InvokeMember("Arguments", System.Reflection.BindingFlags.SetProperty, null, sc, new object[] { args });
                st.InvokeMember("WorkingDirectory", System.Reflection.BindingFlags.SetProperty, null, sc, new object[] { workDir });
                st.InvokeMember("IconLocation", System.Reflection.BindingFlags.SetProperty, null, sc, new object[] { target + ",0" });
                st.InvokeMember("Description", System.Reflection.BindingFlags.SetProperty, null, sc,
                    new object[] { B.AppName + " v" + B.Version });
                st.InvokeMember("Save", System.Reflection.BindingFlags.InvokeMethod, null, sc, null);
            }
            catch { }
        }
    }
}
