using System.Net.Sockets;
using JiYuKiller.Core.Agent;

namespace JiYuKiller.App;

public partial class MainForm
{
    private TextBox _agtPortBox = null!;
    private AgentServer? _agt;
    private ListView _agtList = null!;
    private readonly Dictionary<string, RemoteViewForm> _agtViews = new();

    private TabPage BuildAgentTab()
    {
        var page = new TabPage("⑤ 我的 Agent（自研控制面）");
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6) };
        top.Controls.Add(new Label { Text = "监听端口：", AutoSize = true, Padding = new Padding(0, 5, 0, 0) });
        _agtPortBox = new TextBox { Text = AgtProtocol.DefaultPort.ToString(), Width = 70 };
        top.Controls.Add(_agtPortBox);
        var btnStart = Btn2("启动控制面");
        var btnStop = Btn2("停止");
        top.Controls.AddRange(new Control[] { btnStart, btnStop });

        var cmdBar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6) };
        var btnShutdown = Btn2("关机"); var btnReboot = Btn2("重启");
        var btnLock = Btn2("锁屏"); var btnMsg = Btn2("弹消息");
        var btnExec = Btn2("执行命令"); var btnKill = Btn2("杀进程");
        var btnShot = Btn2("截屏"); var btnView = Btn2("实时看屏");
        var btnPut = Btn2("发文件"); var btnGet = Btn2("收文件");
        var btnLimit = Btn2("限速"); var btnNetOff = Btn2("断网");
        var btnInput = Btn2("键鼠控制");
        cmdBar.Controls.AddRange(new Control[] { btnShutdown, btnReboot, btnLock, btnMsg, btnExec, btnKill, btnShot, btnView, btnPut, btnGet, btnLimit, btnNetOff, btnInput });

        _agtList = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, Font = new Font("Consolas", 9.5F) };
        _agtList.Columns.Add("IP", 130); _agtList.Columns.Add("计算机名", 140);
        _agtList.Columns.Add("用户", 110); _agtList.Columns.Add("OS", 200);
        _agtList.Columns.Add("MAC", 150); _agtList.Columns.Add("上线时间", 140);

        page.Controls.Add(_agtList);
        page.Controls.Add(cmdBar);
        page.Controls.Add(top);

        btnStart.Click += (s, e) => StartAgent();
        btnStop.Click += (s, e) => StopAgent();
        btnShutdown.Click += (s, e) => AgtEach(async c => Log($"关机：{(await c.CommandAsync("shutdown")).Ok}"));
        btnReboot.Click += (s, e) => AgtEach(async c => Log($"重启：{(await c.CommandAsync("reboot")).Ok}"));
        btnLock.Click += (s, e) => AgtEach(async c => Log($"锁屏：{(await c.CommandAsync("lock")).Ok}"));
        btnMsg.Click += (s, e) => AgtMsg();
        btnExec.Click += (s, e) => AgtExec();
        btnKill.Click += (s, e) => AgtKill();
        btnShot.Click += (s, e) => AgtEach(async c => await AgtShot(c));
        btnView.Click += (s, e) => AgtView();
        btnPut.Click += (s, e) => AgtPut();
        btnGet.Click += (s, e) => AgtGet();
        btnLimit.Click += (s, e) => AgtLimit();
        btnNetOff.Click += (s, e) => AgtEach(async c => Log($"断网：{(await c.CommandAsync("qos", "{\"block\":true}")).Ok}"));
        btnInput.Click += (s, e) => Log("键鼠控制：在「实时看屏」窗口里直接点击/按键即可（仅限本机演示用）");
        return page;
    }

    private void StartAgent()
    {
        StopAgent();
        if (!int.TryParse(_agtPortBox.Text, out var port)) port = AgtProtocol.DefaultPort;
        _agt = new AgentServer(port);
        _agt.OnLog += Log;
        _agt.OnOnline += session => Ui(() =>
        {
            var item = new ListViewItem(session.RemoteIp);
            item.SubItems.Add(session.Info.Name); item.SubItems.Add(session.Info.User);
            item.SubItems.Add(session.Info.Os); item.SubItems.Add(session.Info.Mac);
            item.SubItems.Add(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            item.Tag = session.RemoteIp;
            _agtList.Items.Add(item);
            Log($"Agent 上线 {session.RemoteIp}：{session.Info.Name} / {session.Info.User}");
            // 屏幕流帧 → 视图窗口
            session.OnFrame += (s, f) =>
            {
                if (_agtViews.TryGetValue(s.RemoteIp, out var v) && !string.IsNullOrEmpty(f.Frame))
                    v.ShowJpegBase64(f.Frame);
            };
        });
        _agt.OnOffline += session => Ui(() =>
        {
            var item = _agtList.Items.Cast<ListViewItem>().FirstOrDefault(x => x.Text == session.RemoteIp);
            if (item != null) _agtList.Items.Remove(item);
            Log($"Agent 离线 {session.RemoteIp}");
        });
        _agt.Start();
        Log($"Agent 控制面已启动 :{port}（被控端运行 JiYuKiller.Agent.exe -server 本机IP:{port}）");
        RemoteViewForm.InputRouter = async (ip, json) =>
        {
            var s = _agt?.Sessions.Values.FirstOrDefault(x => x.RemoteIp == ip);
            if (s == null) return;
            try
            {
                if (json.Contains("__stop__", StringComparison.Ordinal))
                    await s.CommandAsync("screenstop", "", 5);
                else
                    await s.CommandAsync("input", json, 5);
            }
            catch { }
        };
    }

    private void StopAgent()
    {
        _agt?.Dispose();
        _agt = null;
        foreach (var v in _agtViews.Values) v.Close();
        _agtViews.Clear();
    }

    private List<AgentSession> SelectedAgt()
    {
        var list = _agtList.SelectedItems.Cast<ListViewItem>()
            .Select(x => x.Text)
            .Select(ip => _agt?.Sessions.Values.FirstOrDefault(s => s.RemoteIp == ip))
            .Where(s => s != null).Cast<AgentSession>().ToList();
        if (list.Count == 0 && _agt != null) list = _agt.Sessions.Values.ToList();
        if (list.Count == 0) Log("没有在线的 Agent：先在被控机运行 Agent 连接控制面");
        return list;
    }

    private void AgtEach(Func<AgentSession, Task> work)
    {
        foreach (var s in SelectedAgt())
        {
            var cap = s;
            _ = Task.Run(async () =>
            {
                try { await work(cap); }
                catch (Exception ex) { Log($"Agent {cap.RemoteIp} 操作失败：{ex.Message}"); }
            });
        }
    }

    private async Task AgtShot(AgentSession c)
    {
        var reply = await c.CommandAsync("screenshot");
        if (reply.Ok && reply.Data != null)
        {
            var view = GetAgtView(c.RemoteIp);
            view.ShowJpegBase64(reply.Data);
            Log($"{c.RemoteIp} 截屏：{reply.Data.Length} 字符 base64");
        }
        else Log($"{c.RemoteIp} 截屏失败：{reply.Error}");
    }

    private RemoteViewForm GetAgtView(string ip)
    {
        if (!_agtViews.TryGetValue(ip, out var v))
        {
            v = new RemoteViewForm($"{ip} 屏幕（Agent）", ip);
            _agtViews[ip] = v;
            v.Show();
        }
        return v;
    }

    private void AgtView()
    {
        foreach (var c in SelectedAgt())
        {
            var cap = c;
            var view = GetAgtView(cap.RemoteIp);
            view.Clear();
            _ = Task.Run(async () =>
            {
                var ok = await cap.CommandAsync("screenstart", "{\"fps\":4}");
                if (!ok.Ok) { Log($"{cap.RemoteIp} 开启屏幕流失败：{ok.Error}"); return; }
                Log($"{cap.RemoteIp} 屏幕流已开启（4fps）");
            });
        }
    }

    private void AgtMsg()
    {
        var text = PromptText("发送消息", "消息内容：");
        if (string.IsNullOrEmpty(text)) return;
        AgtEach(async c => Log($"{c.RemoteIp} 消息：{(await c.CommandAsync("msg", text)).Ok}"));
    }

    private void AgtExec()
    {
        var cmd = PromptText("执行命令", "命令行：", "ipconfig");
        if (string.IsNullOrEmpty(cmd)) return;
        AgtEach(async c =>
        {
            var r = await c.CommandAsync("exec", cmd, 15000);
            Log($"{c.RemoteIp} 执行「{cmd}」：{(r.Ok ? (r.Data ?? "").Trim() : r.Error)}");
        });
    }

    private void AgtKill()
    {
        var name = PromptText("杀进程", "进程名（如 StudentMain.exe）：");
        if (string.IsNullOrEmpty(name)) return;
        AgtEach(async c => Log($"{c.RemoteIp} 杀 {name}：{(await c.CommandAsync("kill", name)).Ok}"));
    }

    private void AgtPut()
    {
        using var dlg = new OpenFileDialog { Title = "选择要发送的文件", Multiselect = true };
        if (dlg.ShowDialog() != DialogResult.OK) return;
        var targets = SelectedAgt();
        if (targets.Count == 0) return;
        foreach (var f in dlg.FileNames)
        {
            try
            {
                var data = Convert.ToBase64String(File.ReadAllBytes(f));
                foreach (var c in targets)
                {
                    var cap = c; var name = Path.GetFileName(f);
                    _ = Task.Run(async () =>
                    {
                        var r = await cap.CommandAsync("fileput", $"{{\"name\":\"{name}\",\"data\":\"{data}\"}}", 60000);
                        Log($"{cap.RemoteIp} 发文件 {name}：{(r.Ok ? "成功" : r.Error)}");
                    });
                }
            }
            catch (Exception ex) { Log($"读文件失败：{ex.Message}"); }
        }
    }

    private void AgtGet()
    {
        var path = PromptText("收文件", "对方文件完整路径：", @"C:\Windows\System32\drivers\etc\hosts");
        if (string.IsNullOrEmpty(path)) return;
        AgtEach(async c =>
        {
            var r = await c.CommandAsync("fileget", path, 60000);
            if (r.Ok && r.Data != null)
            {
                var bytes = Convert.FromBase64String(r.Data);
                var name = Path.GetFileName(path);
                var local = Path.Combine(AppContext.BaseDirectory, "received", $"{c.RemoteIp.Replace('.', '_')}_{name}");
                Directory.CreateDirectory(Path.GetDirectoryName(local)!);
                File.WriteAllBytes(local, bytes);
                Log($"{c.RemoteIp} 已下载 {bytes.Length} 字节 → {local}");
            }
            else Log($"{c.RemoteIp} 收文件失败：{r.Error}");
        });
    }

    private void AgtLimit()
    {
        var kbps = PromptText("限速", "限制上行带宽（kbps，如 100 = 100kbps，0 取消限速）：", "100");
        if (!int.TryParse(kbps, out var v)) return;
        AgtEach(async c =>
        {
            var r = await c.CommandAsync("qos", v > 0 ? $"{{\"kbps\":{v}}}" : "{\"kbps\":0}");
            Log($"{c.RemoteIp} {(v > 0 ? $"限速 {v} kbps" : "取消限速")}：{(r.Ok ? "成功" : r.Error)}");
        });
    }
}
