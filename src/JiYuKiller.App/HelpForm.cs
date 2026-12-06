using JiYuKiller.Core.Docs;
using System.Text;

namespace JiYuKiller.App;

/// <summary>
/// 详细帮助窗口：内置图文手册（Markdown → HTML → 内嵌浏览器渲染），支持图片、表格、
/// 代码块、章节跳转、字号缩放。手册与截图以嵌入资源打包，不依赖外部文件。
/// </summary>
public sealed class HelpForm : Form
{
    private readonly WebBrowser _view = new() { Dock = DockStyle.Fill, AllowNavigation = true, IsWebBrowserContextMenuEnabled = true, WebBrowserShortcutsEnabled = true };
    private readonly ComboBox _jump = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 260, Font = new Font("Microsoft YaHei UI", 9.5F) };
    private readonly Label _hint = new() { AutoSize = true, ForeColor = Color.FromArgb(110, 122, 138), Font = new Font("Microsoft YaHei UI", 9F), Padding = new Padding(8, 10, 0, 0) };
    private readonly List<string> _anchors = new();
    private string _htmlPath = "";
    private string _workDir = "";
    private string _lastHtml = "";
    private float _scale = 1f;

    /// <summary>
    /// 挑选一个「纯 ASCII 路径」的工作目录。
    /// 内嵌浏览器（IE/MSHTML）对含中文的 file:// 路径经常直接返回「无法访问此页」，
    /// 所以优先用 C:\ProgramData，其次 exe 目录，最后才退回 %TEMP%。
    /// </summary>
    private static string WorkDir()
    {
        var cands = new List<string>
        {
            // C:\Users\Public\Documents —— 纯 ASCII 且普通用户可写，内嵌浏览器能正常打开
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), "JiYuKiller-help"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "JiYuKiller", "help"),
            Path.Combine(AppContext.BaseDirectory, "help-cache"),
            Path.Combine(Path.GetTempPath(), "JiYuKiller-help"),
        };
        foreach (var c in cands)
        {
            try
            {
                if (c.Any(ch => ch > 127)) continue;    // 含中文的路径一律跳过
                Directory.CreateDirectory(c);
                var probe = Path.Combine(c, ".w");
                File.WriteAllText(probe, "1");
                File.Delete(probe);
                return c;
            }
            catch { }
        }
        return cands[^1];
    }

    /// <summary>把 IE 内核切到 IE11 模式：老引擎会拒绝本地文件、CSS 走样。</summary>
    private static void EnsureEmulation()
    {
        try
        {
            using var k = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(
                @"Software\Microsoft\Internet Explorer\Main\FeatureControl\FEATURE_BROWSER_EMULATION");
            var exe = Path.GetFileName(Environment.ProcessPath ?? "JiYuKiller.App.exe");
            k?.SetValue(exe, 11001, Microsoft.Win32.RegistryValueKind.DWord);
        }
        catch { }
    }

    public HelpForm() : this(null) { }

    public HelpForm(string? extraFile)
    {
        Text = $"JiYuKiller 详细帮助 —— 作者 {MainForm.AuthorName}";
        Width = 1220; Height = 860; MinimumSize = new Size(920, 620);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.FromArgb(240, 243, 247);
        DoubleBuffered = true;

        var bar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top, Height = 44, Padding = new Padding(10, 7, 10, 4),
            BackColor = Color.FromArgb(246, 248, 251), WrapContents = false,
        };
        bar.Controls.Add(new Label { Text = "跳到章节：", AutoSize = true, Padding = new Padding(0, 7, 4, 0), Font = new Font("Microsoft YaHei UI", 9.5F) });
        bar.Controls.Add(_jump);
        bar.Controls.Add(SmallButton("A-", () => Zoom(-1)));
        bar.Controls.Add(SmallButton("A+", () => Zoom(+1)));
        bar.Controls.Add(SmallButton("还原字号", () => { _scale = 1f; Render(); }));
        bar.Controls.Add(SmallButton("刷新", Render));
        bar.Controls.Add(SmallButton("在浏览器中打开", OpenExternally));
        bar.Controls.Add(_hint);

        Controls.Add(_view);
        Controls.Add(bar);

        _jump.SelectedIndexChanged += (s, e) =>
        {
            var i = _jump.SelectedIndex;
            if (i >= 0 && i < _anchors.Count) Navigate("#" + _anchors[i]);
        };

        Shown += (s, e) => { EnsureEmulation(); Render(); };
    }

    private static Button SmallButton(string text, Action act)
    {
        var b = new Button
        {
            Text = text, AutoSize = true, FlatStyle = FlatStyle.Flat,
            Font = new Font("Microsoft YaHei UI", 9F), Margin = new Padding(4, 0, 2, 0),
            Padding = new Padding(10, 4, 10, 4), Cursor = Cursors.Hand, Height = 30,
        };
        b.FlatAppearance.BorderColor = Color.FromArgb(206, 214, 224);
        b.Click += (s, e) => { try { act(); } catch (Exception ex) { MessageBox.Show(ex.Message, "帮助", MessageBoxButtons.OK, MessageBoxIcon.Warning); } };
        return b;
    }

    /// <summary>渲染手册：优先内置资源，其次 exe 旁的 docs 目录。</summary>
    private void Render()
    {
        try
        {
            var workDir = WorkDir();
            Directory.CreateDirectory(workDir);
            _workDir = workDir;
            var imgDir = Path.Combine(workDir, "img");
            Directory.CreateDirectory(imgDir);

            var md = LoadManual();
            ExtractImages(imgDir);
            if (md == null)
            {
                _view.DocumentText = "<p style='font:14px Microsoft YaHei UI'>没有找到内置手册（资源丢失）</p>";
                return;
            }

            if (_scale > 1.001f || _scale < 0.999f)
                md = md.Replace("<style>", "");

            var html = MarkdownRenderer.ToHtml(md, ResolveImage, "JiYuKiller 详细帮助");
            // 字号缩放：在 body 上加 zoom
            if (Math.Abs(_scale - 1f) > 0.001f)
                html = html.Replace("<body>", $"<body style=\"zoom:{_scale:0.00}\">");
            // 生成章节锚点（h2/h3 顺序加 id，供目录跳转）
            html = AddAnchors(html);

            _htmlPath = Path.Combine(workDir, "help.html");
            try { File.WriteAllText(_htmlPath, html, new UTF8Encoding(false)); } catch { }
            FillJump(html);
            if (_jump.Items.Count > 0) _jump.SelectedIndex = 0;
            _lastHtml = html;

            // 用 file:// 加载（路径已保证是纯 ASCII，IE 不会误判）；万一仍失败，
            // DocumentCompleted 里检测到 res:// 错误页会自动退回内联渲染。
            _view.Navigate(new Uri(_htmlPath).AbsoluteUri);
            _hint.Text = $"内置图文手册 · {_jump.Items.Count} 章 · 缩放 {_scale * 100:0}%";
        }
        catch (Exception ex)
        {
            _view.DocumentText = "<pre style='font:13px Consolas'>" + ex.Message + "</pre>";
        }
    }

    private string Render2(string md, string imgDir) => MarkdownRenderer.ToHtml(md, ResolveImage);

    private static string LoadManual()
    {
        // 1) 嵌入资源
        var asm = typeof(HelpForm).Assembly;
        var name = asm.GetManifestResourceNames().FirstOrDefault(n => n.EndsWith("manual.md", StringComparison.OrdinalIgnoreCase));
        if (name != null)
        {
            using var s = asm.GetManifestResourceStream(name)!;
            using var r = new StreamReader(s, Encoding.UTF8);
            return r.ReadToEnd();
        }
        // 2) exe 旁 docs\使用手册-图文版.md
        foreach (var cand in new[]
        {
            Path.Combine(AppContext.BaseDirectory, "docs", "使用手册-图文版.md"),
            Path.Combine(AppContext.BaseDirectory, "..", "..", "docs", "使用手册-图文版.md"),
        })
        {
            var full = Path.GetFullPath(cand);
            if (File.Exists(full)) return File.ReadAllText(full, Encoding.UTF8);
        }
        return null!;
    }

    private static void ExtractImages(string imgDir)
    {
        var asm = typeof(HelpForm).Assembly;
        foreach (var res in asm.GetManifestResourceNames())
        {
            var idx = res.LastIndexOf("img.", StringComparison.OrdinalIgnoreCase);
            if (idx < 0 || !res.EndsWith(".png", StringComparison.OrdinalIgnoreCase)) continue;
            var file = res[(idx + 4)..];              // tab0.png
            var target = Path.Combine(imgDir, file);
            if (File.Exists(target) && new FileInfo(target).Length > 1024) continue;
            using var s = asm.GetManifestResourceStream(res)!;
            using var f = File.Create(target);
            s.CopyTo(f);
        }
    }

    private string ResolveImage(string src)
    {
        var file = Path.GetFileName(src);
        var dir = string.IsNullOrEmpty(_workDir) ? Path.GetTempPath() : _workDir;
        var p = Path.Combine(dir, "img", file);
        return File.Exists(p) ? new Uri(p).AbsoluteUri : src;
    }

    private static string AddAnchors(string html)
    {
        int n = 0;
        html = System.Text.RegularExpressions.Regex.Replace(html, "<h([23])>(.*?)</h[23]>", m =>
            $"<h{m.Groups[1].Value} id=\"sec{++n}\">{m.Groups[2].Value}</h{m.Groups[1].Value}>");
        // 图片自适应窗口宽度、代码块自动折行，避免出现横向滚动条
        const string extra = "<style>img{max-width:100%;height:auto;}pre{white-space:pre-wrap;word-break:break-word;}body{overflow-x:hidden;}</style></head>";
        return html.Contains("</head>") ? html.Replace("</head>", extra) : html;
    }

    /// <summary>从渲染后的 HTML 文本里抓 h2 标题，填进"跳到章节"下拉框（不依赖 DOM，避免 IE 引擎差异）。</summary>
    private void FillJump(string html)
    {
        _jump.Items.Clear(); _anchors.Clear();
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(html, "<h2 id=\"(sec\\d+)\">(.*?)</h2>"))
        {
            var text = System.Text.RegularExpressions.Regex.Replace(m.Groups[2].Value, "<.*?>", "").Trim();
            if (text.Length == 0) continue;
            _anchors.Add(m.Groups[1].Value);
            _jump.Items.Add(text);
        }
    }

    private void Navigate(string hash)
    {
        try
        {
            var id = hash.TrimStart('#');
            var el = _view.Document?.GetElementById(id);
            if (el != null) { el.ScrollIntoView(true); return; }
            _view.Document?.Body?.ScrollIntoView(true);
        }
        catch { }
    }

    private void OpenExternally()
    {
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(_htmlPath) { UseShellExecute = true }); }
        catch { }
    }

    private void Zoom(int delta)
    {
        _scale = Math.Clamp(_scale + delta * 0.1f, 0.8f, 1.6f);
        Render();
    }

    // WebBrowser 文档加载完成后填充章节下拉；若是 IE 的错误页，则改用 DocumentText 内联渲染
    protected override void OnLoad(EventArgs e)
    {
        base.OnLoad(e);
        _view.DocumentCompleted += (s, ev) =>
        {
            var url = ev.Url?.ToString() ?? "";
            if (url.StartsWith("res://", StringComparison.OrdinalIgnoreCase))
            {
                // IE 连本地文件都打不开（中文路径 / 安全策略）→ 图片转 data: 内联，直接喂 DocumentText
                try { _view.DocumentText = InlineImages(_lastHtml); } catch { }
                return;
            }
            if (_jump.Items.Count == 0) FillJump(_lastHtml);
        };
    }

    /// <summary>把 &lt;img src="本地 png"&gt; 换成 base64 data URI，彻底摆脱 file:// 依赖。</summary>
    private string InlineImages(string html)
    {
        return System.Text.RegularExpressions.Regex.Replace(html, "src=\"([^\"]+\\.png)\"", m =>
        {
            try
            {
                var raw = m.Groups[1].Value;
                var p = raw.StartsWith("file://", StringComparison.OrdinalIgnoreCase) ? new Uri(raw).LocalPath : raw;
                if (!File.Exists(p)) return m.Value;
                var b64 = Convert.ToBase64String(File.ReadAllBytes(p));
                return $"src=\"data:image/png;base64,{b64}\"";
            }
            catch { return m.Value; }
        }, System.Text.RegularExpressions.RegexOptions.IgnoreCase);
    }
}
