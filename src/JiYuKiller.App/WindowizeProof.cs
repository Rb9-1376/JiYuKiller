using System.Diagnostics;
using JiYuKiller.Core.Defense;

namespace JiYuKiller.App;

/// <summary>
/// 容器式窗口化的端到端自测（`--prove-windowize`）：
/// 造一个标题为「屏幕广播」的全屏窗口 → 包裹 → 断言父窗口变成我们的容器 → 还原 → 断言回到桌面。
/// 用于验证 BroadcastWindow 的 SetParent 包裹链路，不依赖真的装极域。
/// </summary>
internal static class WindowizeProof
{
    private static int _pass, _fail;

    private static void Check(string name, bool ok, string detail = "")
    {
        if (ok) { _pass++; Console.WriteLine($"[PASS] {name} {detail}"); }
        else { _fail++; Console.WriteLine($"[FAIL] {name} {detail}"); }
    }

    public static int Run()
    {
        Console.WriteLine("== 容器式窗口化自测（BroadcastWindow）==");
        var title = "屏幕广播";
        Form? host = null;
        var ready = new ManualResetEventSlim(false);

        var th = new Thread(() =>
        {
            host = new Form
            {
                Text = title,
                StartPosition = FormStartPosition.Manual,
                Location = new Point(0, 0),
                Size = new Size(1280, 760),
                ShowInTaskbar = false,
            };
            host.Shown += (s, e) => { ready.Set(); };
            Application.Run(host);
        });
        th.SetApartmentState(ApartmentState.STA);
        th.IsBackground = true;
        th.Start();
        ready.Wait(5000);

        try
        {
            IntPtr h = host is null ? IntPtr.Zero : host.Handle;
            Check("造出测试窗口", h != IntPtr.Zero, $"hwnd=0x{h:X}");

            // 让分类器把本进程当成"目标进程"（正常情况由 StudentMain.exe 等触发）
            BroadcastWindow.ProcessWhitelistOverride = Process.GetCurrentProcess().ProcessName;

            var cands = BroadcastWindow.FindCandidates();
            Check("候选里能认出该窗口", cands.Any(c => c.Hwnd == h),
                $"候选 {cands.Count} 个：" + string.Join(",", cands.Select(c => $"0x{c.Hwnd:X}/{c.Title}")));

            int wrapped = BroadcastWindow.WindowizeAll();
            Check("包裹 1 个窗口", wrapped == 1, $"wrapped={wrapped}");
            Check("在管数量为 1", BroadcastWindow.SavedCount == 1, $"saved={BroadcastWindow.SavedCount}");

            Console.WriteLine("  [..]   " + BroadcastWindow.DebugLast);
            var parent = GetParent(h);
            Check("父窗口已变成我们的容器", parent != IntPtr.Zero, $"parent=0x{parent:X}");
            var f = Control.FromHandle(parent) as Form;
            Check("容器是一个普通窗口（可移动/最小化）", f is not null,
                f is null ? "" : $"title=\"{f.Text}\" size={f.ClientSize.Width}x{f.ClientSize.Height}");

            Check("再次扫描不会重复包裹（幂等）",
                BroadcastWindow.WindowizeAll() == 0 && BroadcastWindow.SavedCount == 1,
                $"saved={BroadcastWindow.SavedCount}");

            // 留证：把包裹后的容器整体抓成图（内容来自真实的子窗口）
            TryShot(parent, Path.Combine(Path.GetTempPath(), "JiYuKiller-proof", "windowize.png"));

            int restored = BroadcastWindow.RestoreAll();
            Check("还原 1 个窗口", restored == 1, $"restored={restored}");

            // 还原后应回到顶层（无父窗口）
            Thread.Sleep(200);
            Check("还原后父窗口为空", GetParent(h) == IntPtr.Zero, $"parent=0x{GetParent(h):X}");
        }
        catch (Exception ex)
        {
            _fail++;
            Console.WriteLine("[FAIL] 异常：" + ex);
        }
        finally
        {
            BroadcastWindow.ProcessWhitelistOverride = null;
            try { host?.BeginInvoke(new Action(() => host.Close())); } catch { }
        }

        Console.WriteLine($"\n== 结果: {_pass} 通过 / {_fail} 失败 ==");
        return _fail == 0 ? 0 : 1;
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr GetParent(IntPtr hWnd);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr h, out RECT r);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
    private struct RECT { public int Left, Top, Right, Bottom; }

    /// <summary>用 PrintWindow 抓容器窗口存 PNG（含子窗口内容）。</summary>
    private static void TryShot(IntPtr hwnd, string path)
    {
        try
        {
            if (hwnd == IntPtr.Zero || !GetWindowRect(hwnd, out var r)) return;
            int w = r.Right - r.Left, hh = r.Bottom - r.Top;
            if (w <= 0 || hh <= 0) return;
            using var bmp = new Bitmap(w, hh);
            using (var g = Graphics.FromImage(bmp))
            {
                IntPtr hdc = g.GetHdc();
                PrintWindow(hwnd, hdc, 2);   // PW_RENDERFULLCONTENT
                g.ReleaseHdc(hdc);
            }
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            bmp.Save(path, System.Drawing.Imaging.ImageFormat.Png);
            Console.WriteLine($"[OK] 截图: {Path.GetFullPath(path)} ({w}x{hh})");
        }
        catch (Exception ex) { Console.WriteLine("[warn] 截图失败: " + ex.Message); }
    }
}
