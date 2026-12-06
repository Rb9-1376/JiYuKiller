// 生成多尺寸 ICO（内嵌 PNG，Vista+ 支持）
// 编译：csc /target:exe /out:tools\make-icon.exe tools\MakeIcon.cs /r:System.Drawing.dll
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;

internal static class MakeIcon
{
    private static int Main(string[] args)
    {
        if (args.Length < 2)
        {
            Console.WriteLine("usage: make-icon.exe <source.png> <out.ico>");
            return 1;
        }
        string src = args[0], dst = args[1];
        int[] sizes = new int[] { 16, 24, 32, 48, 64, 128, 256 };

        var blobs = new List<byte[]>();
        using (var img = Image.FromFile(src))
        {
            foreach (int s in sizes)
            {
                using (var bmp = new Bitmap(s, s, PixelFormat.Format32bppArgb))
                {
                    using (var g = Graphics.FromImage(bmp))
                    {
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.SmoothingMode = SmoothingMode.HighQuality;
                        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        g.Clear(Color.Transparent);
                        g.DrawImage(img, 0, 0, s, s);
                    }

                    blobs.Add(ToDib(bmp, s));                   // 全部用传统 BMP 条目
                }
            }
        }

        using (var fs = File.Create(dst))
        using (var bw = new BinaryWriter(fs))
        {
            bw.Write((ushort)0);              // reserved
            bw.Write((ushort)1);              // type = icon
            bw.Write((ushort)sizes.Length);

            int offset = 6 + 16 * sizes.Length;
            for (int i = 0; i < sizes.Length; i++)
            {
                int s = sizes[i];
                bw.Write((byte)(s >= 256 ? 0 : s));
                bw.Write((byte)(s >= 256 ? 0 : s));
                bw.Write((byte)0);            // palette
                bw.Write((byte)0);            // reserved
                bw.Write((ushort)1);          // planes
                bw.Write((ushort)32);         // bpp
                bw.Write((uint)blobs[i].Length);
                bw.Write((uint)offset);
                offset += blobs[i].Length;
            }
            foreach (var b in blobs) bw.Write(b);
        }

        if (args.Length >= 3)
        {
            using (var ic = new Icon(dst, 256, 256))
            using (var bmp = ic.ToBitmap())
            {
                bmp.Save(args[2], ImageFormat.Png);
                Console.WriteLine("[OK] preview " + args[2] + " " + bmp.Width + "x" + bmp.Height);
            }
        }

        var fi = new FileInfo(dst);
        Console.WriteLine("[OK] " + dst + "  " + fi.Length + " bytes  sizes=" + string.Join("/", Array.ConvertAll(sizes, x => x.ToString())));
        return 0;
    }

    /// <summary>生成 32bpp 的 DIB（BITMAPINFOHEADER + BGRA 自底向上 + AND 掩码）。</summary>
    private static byte[] ToDib(Bitmap bmp, int s)
    {
        using (var ms = new MemoryStream())
        using (var bw = new BinaryWriter(ms))
        {
            bw.Write(40);            // biSize
            bw.Write(s);             // biWidth
            bw.Write(s * 2);         // biHeight（XOR + AND 两段）
            bw.Write((short)1);      // biPlanes
            bw.Write((short)32);     // biBitCount
            bw.Write(0);             // biCompression = BI_RGB
            bw.Write(0);             // biSizeImage
            bw.Write(0); bw.Write(0); bw.Write(0); bw.Write(0);

            for (int y = s - 1; y >= 0; y--)
            {
                for (int x = 0; x < s; x++)
                {
                    Color c = bmp.GetPixel(x, y);
                    bw.Write(c.B); bw.Write(c.G); bw.Write(c.R); bw.Write(c.A);
                }
            }

            int maskRow = ((s + 31) / 32) * 4;
            byte[] zero = new byte[maskRow];
            for (int y = 0; y < s; y++) bw.Write(zero);

            bw.Flush();
            return ms.ToArray();
        }
    }
}
