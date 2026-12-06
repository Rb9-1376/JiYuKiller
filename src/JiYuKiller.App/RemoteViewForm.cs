using System.Drawing.Imaging;
using System.Text.Json;
using JiYuKiller.Core.Agent;

namespace JiYuKiller.App;

/// <summary>远程屏幕查看窗口：显示 JPEG/H.264 帧；可选把鼠标键盘事件转发给 Agent。</summary>
public class RemoteViewForm : Form
{
    private readonly PictureBox _pic = new() { Dock = DockStyle.Fill, SizeMode = PictureBoxSizeMode.Zoom, BackColor = Color.Black };
    private readonly TextBox _logBox = new() { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9F) };
    private readonly string? _agentIp;
    private DateTime _lastFrame;
    private long _frameCount;

    public RemoteViewForm(string title, string? agentIp)
    {
        Text = title + "  (帧数 0)";
        Width = 900; Height = 620; StartPosition = FormStartPosition.CenterScreen;
        _agentIp = agentIp;

        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 500 };
        split.Panel1.Controls.Add(_pic);
        var logBox = new GroupBox { Dock = DockStyle.Fill, Text = "通道日志" };
        logBox.Controls.Add(_logBox);
        split.Panel2.Controls.Add(logBox);
        Controls.Add(split);

        if (_agentIp != null)
        {
            _pic.MouseDown += (s, e) => SendMouse(e, true);
            _pic.MouseUp += (s, e) => SendMouse(e, false);
            _pic.MouseMove += (s, e) => { if (e.Button != MouseButtons.None) SendMouse(e, true); };
            KeyPreview = true;
            KeyDown += (s, e) => SendKey(e, true);
            KeyUp += (s, e) => SendKey(e, false);
            FormClosing += (s, e) => StopStream();
        }
    }

    public void ShowJpeg(byte[] jpg)
    {
        try
        {
            using var ms = new MemoryStream(jpg);
            var img = Image.FromStream(ms);
            ShowImage(img);
        }
        catch (Exception ex) { Log($"JPEG 解码失败：{ex.Message}"); }
    }

    public void ShowJpegBase64(string b64)
    {
        try { ShowJpeg(Convert.FromBase64String(b64)); }
        catch (Exception ex) { Log($"帧数据错误：{ex.Message}"); }
    }

    private readonly byte[] _h264Dump = new byte[0];
    public void ShowH264(byte[] h264)
    {
        _frameCount++;
        _lastFrame = DateTime.Now;
        Ui(() => Text = $"{Text.Split('(')[0]}(H.264 帧 {_frameCount}，已缓存 {(_h264Dump.Length + h264.Length) / 1024}KB 原始流，用 VLC/ffplay 解码 Annex-B)");
        Log($"H.264 帧 {h264.Length}B（本机无解码器，仅缓存）");
    }

    public void Clear()
    {
        _frameCount = 0;
        Ui(() => { _pic.Image?.Dispose(); _pic.Image = null; });
    }

    public void Log(string msg) => Ui(() => _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}{Environment.NewLine}"));

    private void Ui(Action act)
    {
        if (InvokeRequired) { try { BeginInvoke(act); } catch { } }
        else act();
    }

    private void ShowImage(Image img)
    {
        _frameCount++;
        Ui(() =>
        {
            var old = _pic.Image;
            _pic.Image = (Image)img.Clone();
            old?.Dispose();
            img.Dispose();
            var baseTitle = Text.Split('(')[0];
            Text = $"{baseTitle}(帧 {_frameCount}  {DateTime.Now:HH:mm:ss})";
        });
    }

    // ---------- 键鼠 → Agent（相对坐标）----------
    private void SendMouse(MouseEventArgs e, bool down)
    {
        var w = _pic.Width; var h = _pic.Height;
        var rel = w > 0 && h > 0
            ? $"{{\"x\":{(float)e.X / w:F4},\"y\":{(float)e.Y / h:F4},\"btn\":{(e.Button == MouseButtons.Right ? 2 : e.Button == MouseButtons.Middle ? 3 : 1)},\"down\":{(down ? "true" : "false")},\"rel\":true}}"
            : null;
        if (rel != null) SendInput($"{{\"mouse\":[{rel}]}}");
    }

    private void SendKey(KeyEventArgs e, bool down)
    {
        SendInput($"{{\"keys\":[{{\"vk\":{e.KeyValue},\"down\":{(down ? "true" : "false")}}}]}}");
    }

    private void SendInput(string json)
    {
        if (_agentIp == null) return;
        var cap = _agentIp;
        _ = Task.Run(async () =>
        {
            try
            {
                // 优先走自定义路由（Mythland 等），否则走 Agent 会话回调
                if (CustomRouter != null) CustomRouter.Invoke(cap, json);
                else InputRouter?.Invoke(cap, json);
                await Task.CompletedTask;
            }
            catch { }
        });
    }

    /// <summary>由 MainForm 注册：把输入事件转发到 Agent 会话。</summary>
    public static Action<string, string>? InputRouter;
    /// <summary>自定义输入路由（Mythland 等非 Agent 通道）。</summary>
    public static Action<string, string>? CustomRouter;

    private void StopStream()
    {
        if (_agentIp == null) return;
        var stop = "{\"__stop__\":true}";
        _ = Task.Run(() =>
        {
            if (CustomRouter != null) CustomRouter.Invoke(_agentIp, stop);
            else InputRouter?.Invoke(_agentIp, stop);
        });
    }
}
