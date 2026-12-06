using System;using System.Drawing;using System.Drawing.Imaging;
internal static class ShowExeIcon{
 static int Main(string[] a){
  using(var ic = Icon.ExtractAssociatedIcon(a[0]))
  using(var b = ic.ToBitmap()){ b.Save(a[1], ImageFormat.Png); Console.WriteLine("[OK] " + ic.Width + "x" + ic.Height + " -> " + a[1]); }
  return 0;
 }
}