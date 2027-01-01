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
        }
        FormClosing += (s, e) =>
        {
            StopStream();
            lock (_h264Lock) { try { _h264Dec?.Dispose(); } catch { } _h264Dec = null; }
        };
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

    /// <summary>显示一张位图（本机桌面预览用；ShowImage 会 Clone 接管并释放传入对象）。</summary>
    public void ShowBitmap(Bitmap bmp) => ShowImage(bmp);

    // ---------- H.264（UMSP 真实桌面流为 H.264 Annex-B，每条记录一个访问单元）→ Media Foundation 解码 ----------
    private H264MftDecoder? _h264Dec;
    private readonly object _h264Lock = new();
    private byte[]? _h264Ps;           // 最近一次 SPS/PPS 参数集（Flush 后重放）
    private bool _h264Replay;          // 下一次非参数集记录前需要拼上参数集
    private long _h264FeedSeq;         // 已送入解码器的记录序号
    private long _h264ServedSeq;       // 已产出画面的记录序号
    private int _h264DecodedFrames;    // 实际解出的画面数
    private int _h264RawFrames;        // 收到的 H264 记录数
    private int _h264DrainScheduled;

    public void ShowH264(byte[] h264)
    {
        if (h264 == null || h264.Length == 0) return;
        _h264RawFrames++;
        _lastFrame = DateTime.Now;
        try
        {
            lock (_h264Lock)
            {
                if (_h264Dec == null)
                {
                    _h264Dec = new H264MftDecoder();
                    Log("H.264 解码器就绪：" + _h264Dec.DecoderInfo);
                }
                bool hasPs = HasNalType(h264, 7) || HasNalType(h264, 8);
                if (hasPs) _h264Ps = (byte[])h264.Clone();
                byte[] feed = h264;
                if (_h264Replay && !hasPs && _h264Ps != null)
                {
                    feed = new byte[_h264Ps.Length + h264.Length];
                    Buffer.BlockCopy(_h264Ps, 0, feed, 0, _h264Ps.Length);
                    Buffer.BlockCopy(h264, 0, feed, _h264Ps.Length, h264.Length);
                    _h264Replay = false;
                }
                _h264FeedSeq++;
                var got = _h264Dec.Feed(feed);
                if (got.Count > 0)
                {
                    _h264ServedSeq = _h264FeedSeq;
                    PresentDecoded(got[got.Count - 1]);
                }
                else
                {
                    ScheduleH264Drain();   // 静止画面时 MFT 把已解出的帧留在内部缓冲，空闲 350ms 后主动 DRAIN 取出
                }
            }
        }
        catch (Exception ex)
        {
            Log("H.264 解码失败：" + ex.Message);
        }
    }

    /// <summary>350ms 内没有新记录且仍无画面产出 → 发送 MFT DRAIN 取出缓冲帧，然后 FLUSH 并登记重放参数集。</summary>
    private void ScheduleH264Drain()
    {
        if (Interlocked.Exchange(ref _h264DrainScheduled, 1) == 1) return;
        _ = Task.Delay(350).ContinueWith(_ =>
        {
            try
            {
                Volatile.Write(ref _h264DrainScheduled, 0);
                H264DecodedFrame? frame = null;
                lock (_h264Lock)
                {
                    if (_h264Dec == null || _h264ServedSeq >= _h264FeedSeq) return;
                    var tail = _h264Dec.DrainEnd();
                    _h264Dec.Flush();
                    _h264Replay = true;
                    _h264ServedSeq = _h264FeedSeq;
                    if (tail.Count > 0) frame = tail[tail.Count - 1];
                }
                if (frame != null) PresentDecoded(frame);
            }
            catch (Exception ex) { Log("H.264 DRAIN 失败：" + ex.Message); }
        });
    }

    private void PresentDecoded(H264DecodedFrame f)
    {
        _h264DecodedFrames++;
        try
        {
            if (_h264DecodedFrames == 1) Log($"H.264 解出首帧：{f.Width}x{f.Height}");
            var bmp = H264MftDecoder.ToBitmap(f);
            ShowImage(bmp);   // ShowImage 负责 Clone/Dispose，并更新 _frameCount 与标题
        }
        catch (Exception ex) { Log("H.264 出图失败：" + ex.Message); }
    }

    /// <summary>粗略检测 Annex-B 字节流里是否有指定 nal_unit_type 的 NAL（7=SPS、8=PPS）。</summary>
    private static bool HasNalType(byte[] d, int want)
    {
        for (int i = 0; i + 4 < d.Length; i++)
        {
            if (d[i] == 0 && d[i + 1] == 0)
            {
                if (d[i + 2] == 1) { if ((d[i + 3] & 0x1F) == want) return true; i += 2; }
                else if (d[i + 2] == 0 && d[i + 3] == 1) { if (i + 4 < d.Length && (d[i + 4] & 0x1F) == want) return true; i += 3; }
            }
        }
        return false;
    }

    public void Clear()
    {
        _frameCount = 0;
        Ui(() => { _pic.Image?.Dispose(); _pic.Image = null; });
    }

    // ---------- 自测探针（仅 --prove-view 使用）----------
    internal Image? ProbeImage => _pic.Image;
    internal int ProbeRawFrames => _h264RawFrames;
    internal int ProbeDecodedFrames => _h264DecodedFrames;
    internal long ProbeShownFrames => _frameCount;
    internal string ProbeLog => _logBox.Text;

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
