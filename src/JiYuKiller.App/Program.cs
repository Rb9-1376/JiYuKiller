namespace JiYuKiller.App;

static class Program
{
    [STAThread]
    static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();

        // 容器式窗口化作自测：JiYuKiller.App.exe --prove-windowize
        if (args.Any(a => string.Equals(a, "--prove-windowize", StringComparison.OrdinalIgnoreCase)))
        {
            int code = WindowizeProof.Run();
            Environment.ExitCode = code;
            return;
        }

        // 屏幕控制可行性自测：JiYuKiller.App.exe --prove-screen <输出目录>
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], "--prove-screen", StringComparison.OrdinalIgnoreCase))
            {
                try { ScreenProof.Run(args[i + 1]); }
                catch (Exception ex) { Console.WriteLine("[FAIL] " + ex); Environment.ExitCode = 2; }
                return;
            }
        }

        // H.264 解码自测：JiYuKiller.App.exe --prove-h264 <记录目录> <输出 PNG>
        for (int i = 0; i < args.Length - 2; i++)
        {
            if (string.Equals(args[i], "--prove-h264", StringComparison.OrdinalIgnoreCase))
            {
                try { Environment.ExitCode = H264Proof.Run(args[i + 1], args[i + 2]); }
                catch (Exception ex) { Console.WriteLine("[FAIL] " + ex); Environment.ExitCode = 2; }
                return;
            }
        }

        // 远程屏幕窗口 H.264 端到端自测：JiYuKiller.App.exe --prove-view <记录目录> <输出 PNG>
        for (int i = 0; i < args.Length - 2; i++)
        {
            if (string.Equals(args[i], "--prove-view", StringComparison.OrdinalIgnoreCase))
            {
                try { Environment.ExitCode = ViewProof.Run(args[i + 1], args[i + 2]); }
                catch (Exception ex) { Console.WriteLine("[FAIL] " + ex); Environment.ExitCode = 2; }
                return;
            }
        }

        // 本机观看回退自测（v3.4.1）：JiYuKiller.App.exe --prove-selfview <本机IP> <输出 PNG>
        for (int i = 0; i < args.Length - 2; i++)
        {
            if (string.Equals(args[i], "--prove-selfview", StringComparison.OrdinalIgnoreCase))
            {
                try { Environment.ExitCode = SelfViewProof.Run(args[i + 1], args[i + 2]); }
                catch (Exception ex) { Console.WriteLine("[FAIL] " + ex); Environment.ExitCode = 2; }
                return;
            }
        }

        MainForm.CmdArgs = args;

        // 自测/截图/命令行场景不弹授权声明；正常启动必须通过授权确认
        bool automation = args.Any(a => a.StartsWith("--", StringComparison.Ordinal))
                          || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("JYK_SKIP_LEGAL"));
        if (!automation && !LegalNotice.EnsureAgreed()) return;

        // 只打开授权声明（调试用）：--notice --snapshot 输出.png
        if (args.Any(a => string.Equals(a, "--notice", StringComparison.OrdinalIgnoreCase)))
        {
            var snapIdx0 = Array.FindIndex(args, a => string.Equals(a, "--snapshot", StringComparison.OrdinalIgnoreCase));
            string? snapPath0 = snapIdx0 >= 0 && snapIdx0 + 1 < args.Length ? args[snapIdx0 + 1] : null;
            using var dlg = new LegalNotice();
            dlg.Shown += async (s, e) =>
            {
                if (snapPath0 == null) return;
                await Task.Delay(1200);
                try { HelpShot.Capture(dlg, snapPath0); } catch { }
            };
            dlg.ShowDialog();
            return;
        }

        // 只打开帮助窗口（便于调试/截图）：--help [--snapshot 输出.png]
        if (args.Any(a => string.Equals(a, "--help", StringComparison.OrdinalIgnoreCase)))
        {
            var form = new HelpForm();
            var snapIdx = Array.FindIndex(args, a => string.Equals(a, "--snapshot", StringComparison.OrdinalIgnoreCase));
            string? snapPath = snapIdx >= 0 && snapIdx + 1 < args.Length ? args[snapIdx + 1] : null;
            form.Shown += async (s, e) =>
            {
                if (snapPath == null) return;
                await Task.Delay(2500);
                try { HelpShot.Capture(form, snapPath); } catch { }
            };
            Application.Run(form);
            return;
        }

        Application.Run(new MainForm());
    }
}
