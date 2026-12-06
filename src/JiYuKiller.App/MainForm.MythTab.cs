// 第七页签：传奇/Mythland 控制面（兼容 Go agent.exe 协议）
using System.Net;
using JiYuKiller.Core.Mythland;

namespace JiYuKiller.App;

public partial class MainForm
{
    private MythlandServer? _mtServer;
    private readonly Dictionary<string, (MythAgent A, ListViewItem Item)> _mtRows = new();
    private RemoteViewForm? _mtView;

    // ---- Tab7: 传奇/Mythland 控制面 ----
    private ListView mtList = null!;
    private TextBox mtPort = null!, mtExecCmd = null!, mtMsgText = null!, mtUrl = null!, mtKillProc = null!, mtDirPath = null!;
    private Button mtStartBtn = null!;
    private Label mtOnlineLbl = null!, _mtStatusLbl = null!;

    private static Label Lbl(string t) => new() { Text = t, AutoSize = true };
    private static TextBox Txt(string t, int w) => new() { Text = t, Width = w > 0 ? w : 240 };

    private TabPage BuildMythTab()
    {
        var tab = new TabPage("传奇/Mythland") { ToolTipText = "Mythland agent 兼容控制面（传奇机房通用远控通道）" };
        InitMythTab(tab);
        return tab;
    }

    private void InitMythTab(TabPage tab)
    {
        var p = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3, Padding = new Padding(8) };
        p.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        p.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));
        p.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        p.RowStyles.Add(new RowStyle(SizeType.Absolute, 28));

        // 顶栏
        var top = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight, WrapContents = false,
            Padding = new Padding(0, 3, 0, 0),
        };
        top.Controls.Add(new Label { Text = "控制端口:", AutoSize = true, Padding = new Padding(0, 9, 0, 0) });
        mtPort = Txt("9001", 76);
        mtPort.Margin = new Padding(4, 6, 8, 0);
        top.Controls.Add(mtPort);
        mtStartBtn = Btn2("启动控制面", () => ToggleMythServer());
        top.Controls.Add(mtStartBtn);
        mtOnlineLbl = new Label { Text = "在线: 0", AutoSize = true, Padding = new Padding(14, 9, 0, 0), ForeColor = Color.FromArgb(0, 120, 212) };
        top.Controls.Add(mtOnlineLbl);
        p.Controls.Add(top, 0, 0);

        // 学生列表
        mtList = new ListView
        {
            Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, MultiSelect = true, GridLines = true,
        };
        foreach (var h in new[] { "IP", "AgentID", "计算机名", "用户", "OS", "CPU%", "内存MB", "最后心跳", "状态" })
            mtList.Columns.Add(h, h == "AgentID" ? 120 : h == "计算机名" || h == "OS" ? 110 : 78);

        // 右侧操作面板（垂直流式，全部 AutoSize，避免裁剪）
        var side = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false,
            AutoScroll = true, Padding = new Padding(6, 4, 4, 4),
            BackColor = Color.FromArgb(250, 251, 253),
        };
        side.Controls.Add(MtRowText("执行命令:", mtExecCmd = Txt("whoami", 246)));
        side.Controls.Add(MtRowBtns(Btn2("对选中执行", () => MtExec(false)), Btn2("全体执行", () => MtExec(true))));
        side.Controls.Add(MtRowText("广播消息:", mtMsgText = Txt("老师通知：请交作业", 246)));
        side.Controls.Add(MtRowBtns(Btn2("发送广播", () => MtBroadcast())));
        side.Controls.Add(MtRowText("打开网址:", mtUrl = Txt("https://www.example.com", 246)));
        side.Controls.Add(MtRowBtns(Btn2("打开网址", () => MtOpenUrl())));
        side.Controls.Add(MtRowText("杀进程:", mtKillProc = Txt("notepad.exe", 246)));
        side.Controls.Add(MtRowBtns(Btn2("终止进程", () => MtKill())));
        side.Controls.Add(MtRowBtns(Btn2("断外网", () => MtWan(true)), Btn2("恢复外网", () => MtWan(false))));
        side.Controls.Add(MtRowBtns(Btn2("实时看屏", () => MtView())));
        side.Controls.Add(MtRowText("目录路径:", mtDirPath = Txt("C:\\", 246)));
        side.Controls.Add(MtRowBtns(Btn2("列目录", () => MtListDir()), Btn2("上传文件", () => MtUpload())));
        side.Controls.Add(MtRowBtns(Btn2("下载文件", () => MtDownload()), Btn2("清日志", () => MtClearLog())));
        side.Controls.Add(new Label
        {
            Text = "提示：目标是装了 agent.exe 的机器（传奇机房通用远控通道）。",
            AutoSize = true, ForeColor = Color.Gray, MaximumSize = new Size(360, 0),
            Margin = new Padding(0, 8, 0, 4),
        });
        // 左右分栏：左列表 + 右操作面板（SplitContainer 保证面板可见、可拖动）
        var split = new SplitContainer
        {
            Dock = DockStyle.Fill, Orientation = Orientation.Vertical,
            FixedPanel = FixedPanel.Panel2, SplitterWidth = 6,
        };
        split.Panel1.Controls.Add(mtList);
        split.Panel2.Controls.Add(side);
        split.SizeChanged += (s, e) =>
        {
            try
            {
                int w = split.Width;
                if (w < 700) return;                     // 容器还没布好时不强行设置，避免越界抛异常
                split.Panel1MinSize = 320;
                split.Panel2MinSize = 376;
                int want = Math.Max(split.Panel1MinSize + 20, w - 404);
                want = Math.Min(want, w - split.Panel2MinSize - split.SplitterWidth);
                if (want > 0 && split.SplitterDistance != want) split.SplitterDistance = want;
            }
            catch { }
        };
        p.Controls.Add(split, 0, 1);

        // 底部状态
        var bottom = new FlowLayoutPanel { Dock = DockStyle.Fill };
        bottom.Controls.Add(new Label { Text = "状态:", AutoSize = true, Padding = new Padding(0, 6, 0, 0) });
        _mtStatusLbl = new Label { Text = "未启动", AutoSize = true, Padding = new Padding(2, 6, 0, 0), ForeColor = Color.DimGray };
        bottom.Controls.Add(_mtStatusLbl);
        p.Controls.Add(bottom, 0, 2);
        tab.Controls.Add(p);
    }

    /// <summary>右侧面板一行：固定宽标签 + 输入框（放同一行，避免截断）。</summary>
    private static FlowLayoutPanel MtRowText(string label, TextBox box)
    {
        var row = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 3, 0, 3) };
        row.Controls.Add(new Label { Text = label, Width = 96, AutoSize = false, TextAlign = ContentAlignment.MiddleLeft });
        box.Margin = new Padding(2, 1, 0, 0);
        row.Controls.Add(box);
        return row;
    }

    private static FlowLayoutPanel MtRowBtns(params Button[] btns)
    {
        var row = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 2, 0, 6) };
        foreach (var b in btns) row.Controls.Add(b);
        return row;
    }

    private void ToggleMythServer()
    {
        if (_mtServer == null)
        {
            if (!int.TryParse(mtPort.Text.Trim(), out var port) || port is < 1 or > 65535) { Log("[Mythland] 端口无效"); return; }
            var srv = new MythlandServer(port);
            srv.OnAgentOnline += a => Ui(() =>
            {
                var key = a.SessionKey;
                if (_mtRows.ContainsKey(key)) return;
                var item = new ListViewItem(new[]
                {
                    a.Info.IP ?? a.RemoteIp.ToString(), a.Info.AgentID ?? "-", a.Info.Hostname ?? "-",
                    a.Info.Username ?? "-", a.Info.OS ?? "-", a.Cpu.ToString("0.0"), a.Mem.ToString("0.0"),
                    "-", "在线",
                });
                item.Tag = key;
                mtList.Items.Add(item);
                _mtRows[key] = (a, item);
                mtOnlineLbl.Text = $"在线: {mtList.Items.Count}";
                Log($"[Mythland] {a.DisplayName} 上线");
            });
            srv.OnAgentOffline += a => Ui(() =>
            {
                if (_mtRows.TryGetValue(a.SessionKey, out var row))
                {
                    mtList.Items.Remove(row.Item);
                    _mtRows.Remove(a.SessionKey);
                    mtOnlineLbl.Text = $"在线: {mtList.Items.Count}";
                }
                Log($"[Mythland] {a.DisplayName} 下线");
            });
            srv.OnHeartbeat += a => Ui(() =>
            {
                if (_mtRows.TryGetValue(a.SessionKey, out var row))
                {
                    row.Item.SubItems[5].Text = a.Cpu.ToString("0.0");
                    row.Item.SubItems[6].Text = a.Mem.ToString("0.0");
                    row.Item.SubItems[7].Text = DateTime.Now.ToString("HH:mm:ss");
                }
            });
            srv.OnScreenData += (a, sd) =>
            {
                try { if (sd.Data is { Length: > 0 } d) _mtView?.ShowJpegBase64(d); } catch { }
            };
            srv.OnLogLine += line => Log($"[Mythland] {line}");
            _mtServer = srv;
            try { srv.Start(); mtStartBtn.Text = "停止控制面"; _mtStatusLbl.Text = $"运行中 :{port}"; Log($"[Mythland] 控制面已启动 :{port}"); }
            catch (Exception ex) { _mtServer = null; Log($"[Mythland] 启动失败: {ex.Message}"); }
        }
        else
        {
            _mtServer.Stop();
            _mtServer = null;
            Ui(() => { mtList.Items.Clear(); _mtRows.Clear(); mtOnlineLbl.Text = "在线: 0"; mtStartBtn.Text = "启动控制面"; _mtStatusLbl.Text = "已停止"; });
            Log("[Mythland] 控制面已停止");
        }
    }

    private MythAgent? MtAgent()
    {
        if (mtList.SelectedItems.Count != 1) { Log("[Mythland] 请选中一台机器"); return null; }
        var key = (string)mtList.SelectedItems[0].Tag!;
        return _mtRows.TryGetValue(key, out var row) ? row.A : null;
    }

    private async void MtExec(bool all)
    {
        var cmd = mtExecCmd.Text.Trim();
        if (string.IsNullOrEmpty(cmd)) return;
        if (all) { if (_mtServer == null) return; await _mtServer.ExecAllAsync(cmd); Log($"[Mythland] 已向 {_mtServer.Agents.Count} 台下发命令: {cmd}"); }
        else if (MtAgent() is { } a) { var r = await a.ExecAsync(cmd); Log($"[Mythland] {a.DisplayName} 输出: {(r == null ? "(超时)" : r.Output)}"); }
    }

    private async void MtBroadcast()
    {
        var text = mtMsgText.Text;
        if (_mtServer == null || string.IsNullOrEmpty(text)) return;
        await _mtServer.BroadcastAllAsync(text);
        Log($"[Mythland] 已向 {_mtServer.Agents.Count} 台广播: {text}");
    }

    private async void MtOpenUrl()
    {
        var url = mtUrl.Text.Trim();
        if (MtAgent() is { } a) { await a.OpenUrlAsync(url); Log($"[Mythland] {a.DisplayName} 打开网址 {url}"); }
    }

    private async void MtKill()
    {
        var name = mtKillProc.Text.Trim();
        if (MtAgent() is { } a) { await a.KillProcessAsync(0); Log($"[Mythland] {a.DisplayName} 杀进程请求已发（PID 接口占位，见备注）"); }
    }

    private async void MtWan(bool off)
    {
        if (MtAgent() is { } a)
        {
            if (off) await a.WanDisableAsync(); else await a.WanEnableAsync();
            Log($"[Mythland] {a.DisplayName} {(off ? "已断外网" : "已恢复外网")}");
        }
    }

    private async void MtView()
    {
        if (MtAgent() is not { } a) return;
        if (_mtView != null && !_mtView.IsDisposed) _mtView.Close();
        _mtView = new RemoteViewForm($"Mythland: {a.DisplayName}", "myth");
        _mtView.Show();
        RemoteViewForm.CustomRouter = (json, ip) => _ = HandleMtInput(a, json);
        await a.StartScreenAsync();
        _mtView.FormClosed += async (s, e) => { try { await a.StopScreenAsync(); } catch { } };
        Log($"[Mythland] 已请求 {a.DisplayName} 屏幕流");
    }

    private async Task HandleMtInput(MythAgent a, string json)
    {
        try
        {
            var evt = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, object>>(json);
            if (evt == null) return;
            if (evt.TryGetValue("__stop__", out _)) { await a.StopScreenAsync(); return; }
            if (evt.TryGetValue("keys", out var keys))
            {
                var arr = System.Text.Json.JsonSerializer.Deserialize<List<Dictionary<string, ushort>>>(keys!.ToString()!);
                foreach (var k in arr!) await a.SendKeyRawAsync(k.GetValueOrDefault("vk"), k.GetValueOrDefault("down") == 1);
            }
            if (evt.TryGetValue("mouse", out var ms))
            {
                var arr = System.Text.Json.JsonSerializer.Deserialize<List<Dictionary<string, int>>>(ms!.ToString()!);
                foreach (var m in arr!)
                    await a.SendMouseRawAsync(m.GetValueOrDefault("x"), m.GetValueOrDefault("y"),
                        m.GetValueOrDefault("btn"), m.GetValueOrDefault("down") == 1, m.GetValueOrDefault("rel") == 1);
            }
        }
        catch (Exception ex) { Log($"[Mythland] 输入转发失败: {ex.Message}"); }
    }

    private async void MtListDir()
    {
        var path = mtDirPath.Text.Trim();
        if (path.Length == 0) path = "C:\\";
        if (MtAgent() is { } a)
        {
            var r = await a.ListDirAsync(path);
            if (r == null) { Log($"[Mythland] 列目录超时"); return; }
            Log($"[Mythland] {path} 共 {r.Files.Count} 项:");
            foreach (var f in r.Files.Take(200))
                Log($"   {(f.IsDir ? "[D]" : "[F]")} {f.Name,-40} {f.Size}");
        }
    }

    private async void MtUpload()
    {
        if (MtAgent() is not { } a) return;
        using var dlg = new OpenFileDialog { Title = "选择要上传到被控机的文件", Multiselect = false };
        if (dlg.ShowDialog() != DialogResult.OK) return;
        var remote = Path.Combine(mtDirPath.Text.Trim().Length > 0 ? mtDirPath.Text.Trim() : "C:\\", Path.GetFileName(dlg.FileName));
        await a.UploadFileAsync(dlg.FileName, remote);
        Log($"[Mythland] 上传 {dlg.FileName} → {remote} 已发送");
    }

    private async void MtDownload()
    {
        if (MtAgent() is not { } a) return;
        var remote = mtDirPath.Text.Trim();
        if (remote.Length == 0) { Log("[Mythland] 目录框填要下载的远程文件路径"); return; }
        var local = Path.Combine("received", Path.GetFileName(remote));
        Directory.CreateDirectory("received");
        var parts = new List<string>();
        var got = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        a.OnFileTransfer += (ag, t) =>
        {
            try
            {
                if (!string.IsNullOrEmpty(t.Data))
                {
                    lock (parts) parts.Add(t.Data);
                    if (t.Done)
                    {
                        byte[] bytes;
                        lock (parts) bytes = Convert.FromBase64String(string.Concat(parts));
                        File.WriteAllBytes(local, bytes);
                        got.TrySetResult(true);
                    }
                }
            }
            catch (Exception ex) { Log($"[Mythland] 接收文件异常: {ex.Message}"); got.TrySetResult(false); }
        };
        await a.RequestDownloadAsync(remote, local);
        var ok = await Task.WhenAny(got.Task, Task.Delay(15000)) == got.Task && await got.Task;
        Log($"[Mythland] 下载 {remote} → {local} {(ok ? "完成" : "超时/失败")}");
    }

    private async void MtClearLog()
    {
        if (MtAgent() is { } a) { await a.ClearLogAsync(); Log($"[Mythland] {a.DisplayName} 日志已清"); }
    }
}