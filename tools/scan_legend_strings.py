import os, re, sys, json

root = r"D:\MyGitProjects\JiYuKiller\_src\legend\v986\cab"
out = r"D:\MyGitProjects\JiYuKiller\_analysis\11-legend-binary-strings.md"

patterns = [
    ("registry", rb"SOFTWARE\\\\(?:Wow6432Node\\\\)?[A-Za-z0-9_\\\\. ]{2,60}"),
    ("legend_key", rb"(?:Legend|LegendSoft|SECService|PsGhost|GtSRun|CopyServer|Teacher|Student)[A-Za-z0-9_\\\\.]{0,40}"),
    ("password", rb"[Pp]ass(?:word|wd|Word|wdkey)[A-Za-z0-9_\\\\.]{0,40}"),
    ("port", rb"(?:port|Port|PORT)[\"']?\s*[:=]\s*[\"']?\d{2,5}"),
    ("udp_tcp", rb"(?:UDP|TCP)\s*(?:port)?\s*[:=]?\s*\d{3,5}"),
]

def ascii_strings(b, minlen=4):
    return re.findall(rb"[\x20-\x7e]{%d,}" % minlen, b)

def utf16_strings(b, minlen=4):
    return re.findall((rb"(?:[\x20-\x7e]\x00){%d,}" % minlen), b)

results = {}
files = [f for f in os.listdir(root) if os.path.isfile(os.path.join(root, f))]
files.sort()
for fn in files:
    p = os.path.join(root, fn)
    if os.path.getsize(p) > 40 * 1024 * 1024:
        continue
    try:
        b = open(p, "rb").read()
    except Exception:
        continue
    hits = []
    for kind, pat in patterns:
        for m in re.finditer(pat, b):
            s = m.group(0)
            txt = s.decode("latin1", "replace")
            if kind in ("registry", "legend_key", "password") and len(txt) > 4:
                hits.append((kind, txt))
    # ports in utf16 too
    for m in re.finditer(rb"port", b, re.I):
        seg = b[m.start(): m.start()+40]
        for mm in re.finditer(rb"\d{2,5}", seg):
            hits.append(("port-ctx", mm.group(0).decode()))
    if hits:
        uniq = sorted(set(hits))
        results[fn] = uniq[:60]

lines = ["# 传奇电子教室 V9.86 安装包二进制字符串证据（自动扫描）", ""]
lines.append("扫描目录：`%s`；文件数 %d" % (root, len(files)))
lines.append("")
for fn, hits in results.items():
    lines.append("## %s" % fn)
    for kind, txt in hits:
        lines.append("- [%s] `%s`" % (kind, txt.replace("`", "'")))
    lines.append("")
open(out, "w", encoding="utf-8").write("\n".join(lines))
print("wrote", out, "files with hits:", len(results))
