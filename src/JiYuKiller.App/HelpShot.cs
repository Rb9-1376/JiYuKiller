using System.Drawing.Imaging;
using System.Runtime.InteropServices;

namespace JiYuKiller.App;

/// <summary>把窗口（含 WebBrowser 这类原生子控件）抓成 PNG：PrintWindow + PW_RENDERFULLCONTENT。</summary>
internal static class HelpShot
{
    private const int PW_RENDERFULLCONTENT = 2;

    [DllImport("user32.dll")]
    private static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);

    [DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int Left, Top, Right, Bottom; }

    public static void Capture(Form form, string path)
    {
        var hwnd = form.Handle;
        if (!GetWindowRect(hwnd, out var r)) return;
        int w = Math.Max(1, r.Right - r.Left), h = Math.Max(1, r.Bottom - r.Top);
        using var bmp = new Bitmap(w, h);
        using (var g = Graphics.FromImage(bmp))
        {
            var hdc = g.GetHdc();
            try { PrintWindow(hwnd, hdc, PW_RENDERFULLCONTENT); }
            finally { g.ReleaseHdc(hdc); }
        }
        bmp.Save(path, ImageFormat.Png);
        File.WriteAllText(path + ".ok", $"{w}x{h}");
    }
}
