using System.Drawing.Imaging;

namespace JiYuKiller.App;

/// <summary>
/// H.264 解码自测（--prove-h264 &lt;记录目录&gt; &lt;输出 PNG&gt;）：把目录下按名称排序的 rec-*.h264 / *.h264
/// 逐条送入 <see cref="H264MftDecoder"/>（每条一个访问单元），取最后一帧存 PNG 并打印统计。
/// </summary>
internal static class H264Proof
{
    public static int Run(string dir, string outPng)
    {
        try { Console.OutputEncoding = System.Text.Encoding.UTF8; } catch { }
        if (!Directory.Exists(dir)) { Console.WriteLine("[FAIL] 目录不存在: " + dir); return 2; }
        var files = Directory.GetFiles(dir, "*.h264")
            .Where(f => !Path.GetFileName(f).StartsWith("stream", StringComparison.OrdinalIgnoreCase))
            .OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList();
        if (files.Count == 0) { Console.WriteLine("[FAIL] 没有 .h264 记录文件"); return 2; }
        H264DecodedFrame? last = null;
        int frames = 0, fed = 0, failed = 0;
        bool eager = Environment.GetEnvironmentVariable("JYK_H264_EAGER") == "1";
        bool noFlush = Environment.GetEnvironmentVariable("JYK_H264_NOFLUSH") == "1";
        byte[]? psCache = null;
        bool needReplay = false;
        try
        {
            int wantW = int.TryParse(Environment.GetEnvironmentVariable("JYK_H264_W"), out var w0) ? w0 : 0;
            int wantH = int.TryParse(Environment.GetEnvironmentVariable("JYK_H264_H"), out var h0) ? h0 : 0;
            using var dec = new H264MftDecoder(wantW, wantH);
            Console.WriteLine($"decoder={dec.DecoderInfo} 初始输出 {dec.Width}x{dec.Height}");
            Console.WriteLine("协商: " + dec.NegotiationLog);
            foreach (var f in files)
            {
                byte[] data = File.ReadAllBytes(f);
                if (data.Length == 0) continue;
                // 记录是否带参数集（SPS=7 / PPS=8）
                bool hasPs = HasNalType(data, 7) || HasNalType(data, 8);
                if (hasPs) psCache = (byte[])data.Clone();
                byte[] feedData = data;
                if (eager && needReplay && !hasPs && psCache != null)
                {
                    feedData = new byte[psCache.Length + data.Length];
                    Buffer.BlockCopy(psCache, 0, feedData, 0, psCache.Length);
                    Buffer.BlockCopy(data, 0, feedData, psCache.Length, data.Length);
                    needReplay = false;
                }
                var got = dec.Feed(feedData);
                if (eager && got.Count == 0)
                {
                    var tail = dec.DrainEnd();
                    if (tail.Count > 0) got.AddRange(tail);
                    if (!noFlush) { dec.Flush(); needReplay = true; }
                }
                else if (hasPs && eager) needReplay = false;
                fed++;
                frames += got.Count;
                Console.WriteLine($"  feed {Path.GetFileName(f)} {data.Length}B → 解出 {got.Count} 帧；当前 {dec.Width}x{dec.Height}");
                if (got.Count > 0) last = got[got.Count - 1];
                if (dec.LastError.Length > 0) { failed++; Console.WriteLine("     LastError: " + dec.LastError); }
                if (got.Count > 0 && last != null)
                {
                    using var bmp = H264MftDecoder.ToBitmap(last);
                    bmp.Save(outPng, ImageFormat.Png);
                }
            }
            if (Environment.GetEnvironmentVariable("JYK_H264_DRAIN") == "1")
            {
                var tail = dec.DrainEnd();
                frames += tail.Count;
                Console.WriteLine($"  DRAIN 取出 {tail.Count} 帧");
                if (tail.Count > 0) { last = tail[tail.Count - 1]; failed = 0; }
            }
            Console.WriteLine($"[H264] 送入 {fed} 条记录，解出 {frames} 帧，错误 {failed}，解码器 {dec.Width}x{dec.Height}，最后错误: {(dec.LastError.Length > 0 ? dec.LastError : "无")}");
            Console.WriteLine("Diag: " + dec.Diag);
        }
        catch (Exception ex)
        {
            Console.WriteLine("[FAIL] 解码异常: " + ex);
            return 3;
        }
        if (last == null) { Console.WriteLine("[FAIL] 未解出任何帧"); return 4; }
        File.WriteAllBytes(Path.ChangeExtension(outPng, ".bgra"), last.Bgra);
        using (var bmp = H264MftDecoder.ToBitmap(last)) bmp.Save(outPng, ImageFormat.Png);
        Console.WriteLine($"[OK] 最后一帧 {last.Width}x{last.Height} BGRA {last.Bgra.Length}B → {outPng}");
        return 0;
    }

    /// <summary>粗略检测 Annex-B 字节流里是否有指定 nal_unit_type 的 NAL。</summary>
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
}
