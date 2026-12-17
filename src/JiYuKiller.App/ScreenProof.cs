using System.Drawing.Imaging;
using System.Net;
using System.Net.Sockets;
using JiYuKiller.Core.Agent;
using JiYuKiller.Core.JiYu;
using JiYuKiller.Core.Protocol;

namespace JiYuKiller.App;

/// <summary>
/// 屏幕控制可行性自测（--prove-screen &lt;输出目录&gt;）。
/// A 路：自研 Agent 控制面 —— 真实 TCP + 真实桌面截屏 + RemoteViewForm 渲染（等价于"控制学生机屏幕"）。
/// B 路：极域 UMSP 协议 —— 伪造学生端媒体服务（TCP 4806，SHCO 订阅 → TKPC/HJRF 帧），
///        用极域屏幕流客户端解码后在同一窗口渲染（等价于"极域开启屏幕监控看到对方屏幕"）。
/// </summary>
internal static class ScreenProof
{
    public static void Run(string outDir)
    {
        System.IO.Directory.CreateDirectory(outDir);

        // ---------------- A 路：自研 Agent（真实跨进程/跨机同款通道）----------------
        Console.WriteLine("[A] 自研 Agent 控制面：启动控制端 AgentServer(19552) + 被控端 AgtClient …");
        var server = new AgentServer(19552);
        server.Start();
        var client = new AgtClient("127.0.0.1", 19552);
        if (!client.ConnectAsync().GetAwaiter().GetResult()) { Console.WriteLine("[A] 被控端连接失败"); return; }
        client.StartLoop();

        AgentSession? session = null;
        for (int i = 0; i < 50 && session == null; i++) { Thread.Sleep(100); session = server.Sessions.Values.FirstOrDefault(); }
        if (session == null) { Console.WriteLine("[A] 被控端未上线"); return; }
        Console.WriteLine($"[A] 被控端已上线：{session.Info?.Name} / {session.Remote}");

        var frameA = TakeFrame(session);
        if (frameA == null) { Console.WriteLine("[A] 未取到屏幕帧"); return; }
        Console.WriteLine($"[A] 收到屏幕帧 JPEG {frameA.Length} 字节");

        // ---------------- B 路：极域 UMSP 协议 ----------------
        Console.WriteLine("[B] 极域 UMSP：启动伪造学生端媒体服务 TCP 14806（SHCO → TKPC/HJRF）…");
        var media = new JiYuMediaServer(14806, () => AgtClient.ToJpeg(AgtClient.CaptureScreen()), fps: 2);
        media.OnLog += m => Console.WriteLine("    [media] " + m);
        media.Start();

        var stream = new JiYuScreenStream("127.0.0.1", 14806) { TriggerEncoder = false };
        byte[]? frameB = null;
        stream.OnJpegFrame += b => frameB ??= b;
        stream.OnLog += m => Console.WriteLine("    [umsp] " + m);
        stream.ConnectAsync().GetAwaiter().GetResult();
        for (int i = 0; i < 60 && frameB == null; i++) Thread.Sleep(100);
        if (frameB == null) { Console.WriteLine("[B] 未收到 JPEG 帧"); return; }
        Console.WriteLine($"[B] 极域屏幕流解码成功：JPEG {frameB.Length} 字节");

        // ---------------- 用软件自己的远程屏幕窗口渲染并截图 ----------------
        string pathA = System.IO.Path.Combine(outDir, "prove-A-agent-screen.png");
        string pathB = System.IO.Path.Combine(outDir, "prove-B-jiyu-umsp-screen.png");
        Render(pathA, "A 路：自研 Agent 控制面 —— 被控端 127.0.0.1（真实桌面帧）", frameA, "127.0.0.1");
        Render(pathB, "B 路：极域 UMSP 协议 —— 伪造学生端推流（TCP 4806）", frameB, "127.0.0.1");

        Console.WriteLine($"[OK] 截图已保存：\n     {pathA}\n     {pathB}");

        stream.Dispose();
        media.Dispose();
        try { client.Dispose(); } catch { }
        server.Dispose();
    }

    private static byte[]? TakeFrame(AgentSession session)
    {
        byte[]? got = null;
        void OnFrame(AgentSession s, AgtFrame f)
        {
            if (f.Kind == "jpeg" && f.Frame != null) got ??= Convert.FromBase64String(f.Frame);
        }
        session.OnFrame += OnFrame;
        session.CommandAsync("screenstart", new Dictionary<string, object?> { ["fps"] = 2 }, 5).GetAwaiter().GetResult();
        for (int i = 0; i < 50 && got == null; i++) Thread.Sleep(100);
        session.CommandAsync("screenstop", "1", 5).GetAwaiter().GetResult();
        session.OnFrame -= OnFrame;
        return got;
    }

    private static void Render(string path, string title, byte[] jpeg, string peer)
    {
        var form = new RemoteViewForm(title, peer);
        form.Show();
        Application.DoEvents();
        form.ShowJpeg(jpeg);
        for (int i = 0; i < 6; i++) { Application.DoEvents(); Thread.Sleep(120); }
        form.Refresh();
        Application.DoEvents();
        using var bmp = new Bitmap(form.ClientSize.Width, form.ClientSize.Height);
        form.DrawToBitmap(bmp, new Rectangle(0, 0, bmp.Width, bmp.Height));
        bmp.Save(path, ImageFormat.Png);
        form.Close();
        form.Dispose();
        Application.DoEvents();
    }
}
