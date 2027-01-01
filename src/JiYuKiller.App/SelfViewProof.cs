namespace JiYuKiller.App;

/// <summary>
/// 「本机观看本机」自测（v3.4.1）：目标 IP 属于本机网卡时，真机实测 StudentMain 会忽略源 IP==目标 IP 的
/// UMSP feature 8 请求，因此界面自动回退为本机桌面采集（GDI）。本自测走与界面相同的 RemoteViewForm +
/// MainForm.LocalPreviewLoop 路径，1.5 秒后截图证明窗口有画面。
/// 用法：JiYuKiller.App.exe --prove-selfview &lt;本机IP&gt; &lt;输出 PNG&gt;
/// </summary>
public static class SelfViewProof
{
    public static int Run(string ip, string outPng, int millis = 1500)
    {
        if (!JiYuKiller.Core.JiYu.JiYuScreenStream.IsLocalAddress(ip))
        {
            Console.WriteLine($"[FAIL] {ip} 不是本机网卡 IP，本模式仅验证本机回退路径");
            return 2;
        }
        using var form = new RemoteViewForm($"{ip} 屏幕（本机预览）", null) { Width = 1000, Height = 700 };
        using var cts = new CancellationTokenSource();
        DateTime started = DateTime.MinValue;
        form.FormClosed += (s, e) => { try { cts.Cancel(); } catch { } };
        var timer = new System.Windows.Forms.Timer { Interval = 100 };
        timer.Tick += (s, e) =>
        {
            if (started == DateTime.MinValue || (DateTime.Now - started).TotalMilliseconds < millis) return;
            timer.Stop();
            try
            {
                var img = form.ProbeImage;
                if (img != null)
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPng))!);
                    img.Save(outPng, System.Drawing.Imaging.ImageFormat.Png);
                }
                try { HelpShot.Capture(form, Path.ChangeExtension(outPng, ".form.png")); } catch { }
            }
            catch (Exception ex) { Console.WriteLine("[WARN] 保存失败：" + ex.Message); }
            Console.WriteLine($"[统计] 本机 {ip} 窗口显示 {form.ProbeShownFrames} 帧，图像 {(form.ProbeImage != null ? form.ProbeImage.Width + "x" + form.ProbeImage.Height : "无")}");
            Console.WriteLine("[日志] " + form.ProbeLog.Replace("\r\n", " | "));
            form.Close();
        };
        form.Shown += (s, e) =>
        {
            started = DateTime.Now;
            form.Log($"检测到 {ip} 是本机 IP：StudentMain 会忽略源 IP==目标 IP 的 UMSP feature 8 观看请求。");
            form.Log("本机预览：GDI 桌面采集（约 5 帧/秒）");
            _ = Task.Run(() => MainForm.LocalPreviewLoop(form, cts.Token));
            timer.Start();
        };
        Application.Run(form);
        bool ok = form.ProbeShownFrames > 0 && File.Exists(outPng);
        Console.WriteLine(ok ? "[OK] 本机屏幕预览已显示并出图" : "[FAIL] 本机屏幕预览未显示出画面");
        return ok ? 0 : 1;
    }
}
