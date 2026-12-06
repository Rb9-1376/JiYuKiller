using System.Text;
using System.Text.RegularExpressions;

namespace JiYuKiller.Core.Docs;

/// <summary>
/// 极简 Markdown → HTML 渲染器（只覆盖本项目手册用到的语法，够用且零依赖）。
/// 支持：# 标题、**粗体**、`行内代码`、```围栏代码```、| 表格 |、- / 1. 列表、
/// ![图](路径)、[链接](url)、> 引用、--- 分隔线、普通段落。
/// 图片路径经 imageResolver 换成可访问的绝对路径/file:// URI。
/// </summary>
public static class MarkdownRenderer
{
    public static string ToHtml(string markdown, Func<string, string>? imageResolver = null, string title = "帮助")
    {
        var sb = new StringBuilder();
        var lines = markdown.Replace("\r\n", "\n").Split('\n');
        bool inCode = false, inList = false, inTable = false, inQuote = false;
        var code = new StringBuilder();

        void CloseList() { if (inList) { sb.AppendLine("</ul>"); inList = false; } }
        void CloseTable() { if (inTable) { sb.AppendLine("</table>"); inTable = false; } }
        void CloseQuote() { if (inQuote) { sb.AppendLine("</blockquote>"); inQuote = false; } }
        void CloseAll() { CloseList(); CloseTable(); CloseQuote(); }

        foreach (var raw in lines)
        {
            var line = raw;

            if (line.TrimStart().StartsWith("```"))
            {
                CloseAll();
                if (!inCode) { inCode = true; code.Clear(); sb.AppendLine("<pre><code>"); }
                else { inCode = false; sb.AppendLine(H(code.ToString()) + "</code></pre>"); }
                continue;
            }
            if (inCode) { code.AppendLine(line); continue; }

            if (line.Trim().Length == 0) { CloseAll(); sb.AppendLine(); continue; }

            // 表格
            if (line.TrimStart().StartsWith('|'))
            {
                CloseList(); CloseQuote();
                var cells = line.Trim().Trim('|').Split('|').Select(c => c.Trim()).ToArray();
                var isSep = cells.All(c => Regex.IsMatch(c, "^:?-{2,}:?$"));
                if (!isSep)
                {
                    if (!inTable) { sb.AppendLine("<table>"); inTable = true; }
                    sb.Append("<tr>");
                    foreach (var c in cells) sb.Append($"<td>{Inline(c, imageResolver)}</td>");
                    sb.AppendLine("</tr>");
                }
                continue;
            }
            else CloseTable();

            // 标题
            var mh = Regex.Match(line, "^(#{1,6})\\s+(.*)$");
            if (mh.Success)
            {
                CloseAll();
                int lvl = mh.Groups[1].Length;
                sb.AppendLine($"<h{lvl}>{Inline(mh.Groups[2].Value, imageResolver)}</h{lvl}>");
                continue;
            }

            // 分隔线
            if (Regex.IsMatch(line.Trim(), "^(-{3,}|\\*{3,})$")) { CloseAll(); sb.AppendLine("<hr/>"); continue; }

            // 引用
            if (line.TrimStart().StartsWith('>'))
            {
                CloseList();
                if (!inQuote) { sb.AppendLine("<blockquote>"); inQuote = true; }
                sb.AppendLine(Inline(line.TrimStart()[1..].Trim(), imageResolver));
                continue;
            }
            else CloseQuote();

            // 列表
            var ml = Regex.Match(line, @"^\s*([-*+]|\d+\.)\s+(.*)$");
            if (ml.Success)
            {
                if (!inList) { sb.AppendLine("<ul>"); inList = true; }
                sb.AppendLine($"<li>{Inline(ml.Groups[2].Value, imageResolver)}</li>");
                continue;
            }
            else CloseList();

            sb.AppendLine($"<p>{Inline(line, imageResolver)}</p>");
        }
        if (inCode) sb.AppendLine("</code></pre>");
        CloseAll();

        var css = """
          body{font-family:'Microsoft YaHei UI','Segoe UI',sans-serif;font-size:14px;line-height:1.72;color:#26313d;margin:0;padding:18px 26px 60px;background:#fff}
          h1{font-size:22px;border-bottom:2px solid #dfe6ef;padding-bottom:6px;margin-top:28px}
          h2{font-size:18px;color:#12405f;border-left:4px solid #1f6feb;padding-left:8px;margin-top:24px}
          h3{font-size:15.5px;color:#1d4f7c;margin-top:18px}
          code{background:#f2f5f9;border:1px solid #e2e8f0;border-radius:3px;padding:1px 4px;font-family:Consolas,monospace;font-size:12.5px;color:#9a3412}
          pre{background:#0f1b2b;color:#e6edf6;padding:10px 12px;border-radius:6px;overflow:auto;font-size:12.5px;line-height:1.55}
          pre code{background:none;border:none;color:#e6edf6;padding:0}
          table{border-collapse:collapse;margin:10px 0;font-size:13px}
          td,th{border:1px solid #d7e0ea;padding:5px 10px}
          tr:nth-child(odd) td{background:#f7fafd}
          blockquote{border-left:4px solid #cbd5e1;margin:8px 0;padding:4px 12px;color:#55606e;background:#f8fafc}
          img{max-width:100%;border:1px solid #cdd7e2;border-radius:6px;margin:8px 0;display:block}
          ul{margin:6px 0 6px 22px}
          li{margin:3px 0}
          a{color:#175cd3}
          hr{border:none;border-top:1px dashed #d7e0ea;margin:18px 0}
          """;
        var head = "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"/><title>" + H(title) + "</title><style>" + css + "</style></head><body>";
        return head + sb + "</body></html>";
    }

    private static string Inline(string s, Func<string, string>? imageResolver)
    {
        s = H(s);
        // 图片
        s = Regex.Replace(s, @"!\[(.*?)\]\((.*?)\)", m =>
        {
            var alt = m.Groups[1].Value;
            var src = m.Groups[2].Value;
            var resolved = imageResolver != null ? imageResolver(src) : src;
            return $"<img alt=\"{alt}\" src=\"{resolved}\"/>";
        });
        // 链接
        s = Regex.Replace(s, @"\[(.*?)\]\((.*?)\)", m => $"<a href=\"{m.Groups[2].Value}\">{m.Groups[1].Value}</a>");
        // 粗体 / 斜体 / 行内代码
        s = Regex.Replace(s, @"\*\*(.+?)\*\*", "<b>$1</b>");
        s = Regex.Replace(s, @"(?<!\*)\*([^*]+)\*(?!\*)", "<i>$1</i>");
        s = Regex.Replace(s, "`([^`]+)`", "<code>$1</code>");
        return s;
    }

    private static string H(string s) => s
        .Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");
}
