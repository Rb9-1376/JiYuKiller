namespace JiYuKiller.App;

/// <summary>
/// 远程屏幕窗口（RemoteViewForm.ShowH264 → Media Foundation 解码 → 出图）端到端自测：
/// 把真实抓包得到的一组 H.264 记录（每条一个访问单元）依次喂给窗口，等待静止画面 DRAIN 定时器取帧，
/// 然后截图证明窗口里显示了真实画面。
/// 用法：JiYuKiller.App.exe --prove-view &lt;记录目录&gt; &lt;输出 PNG&gt;
/// </summary>
public static class ViewProof
{
    public static int Run(string recDir, string outPng)
    {
        var files = Directory.Exists(recDir)
            ? Directory.GetFiles(recDir, "*.h264")
                .Where(f => !Path.GetFileName(f).StartsWith("stream", StringComparison.OrdinalIgnoreCase))
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList()
            : new List<string>();
        if (files.Count == 0) { Console.WriteLine("[FAIL] 没有记录文件：" + recDir); return 2; }

        var form = new RemoteViewForm("H.264 桌面流自测", null) { Width = 1000, Height = 700 };
        int idx = 0;
        DateTime doneAt = DateTime.MinValue;
        var timer = new System.Windows.Forms.Timer { Interval = 40 };
        timer.Tick += (s, e) =>
        {
            if (idx < files.Count)
            {
                form.ShowH264(File.ReadAllBytes(files[idx++]));
                if (idx == files.Count) doneAt = DateTime.Now;
                return;
            }
            if ((DateTime.Now - doneAt).TotalMilliseconds < 1500) return;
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
            Console.WriteLine($"[统计] 送入记录 {idx} 条，解出画面 {form.ProbeDecodedFrames} 帧，窗口显示 {form.ProbeShownFrames} 帧，图像 {(form.ProbeImage != null ? form.ProbeImage.Width + "x" + form.ProbeImage.Height : "无")}");
            Console.WriteLine("[日志] " + form.ProbeLog.Replace("\r\n", " | "));
            form.Close();
        };
        form.Shown += (s, e) => timer.Start();
        Application.Run(form);
        bool ok = form.ProbeDecodedFrames > 0 && File.Exists(outPng);
        Console.WriteLine(ok ? "[OK] H.264 桌面流已在远程屏幕窗口中显示并出图" : "[FAIL] 未在窗口中显示出画面");
        return ok ? 0 : 1;
    }
}
