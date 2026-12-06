import os, re

root = r"D:\MyGitProjects\JiYuKiller\_src\legend\v986\cab"
out = r"D:\MyGitProjects\JiYuKiller\_analysis\11-legend-binary-strings.md"
markers = [b"CopyServer", b"GtSRun", b"SECService", b"Student.ini", b"PsGhost.exe",
           b"NetServer", b"Rockey", b"PassWord", b"Password", b"SOFTWARE\\",
           b"Legend", b"Teacher.exe", b"PsMinScr", b"PsCheck", b"6000", b"8000",
           b"4705", b"UDP", b"TCP"]
hits = {}
for fn in sorted(os.listdir(root)):
    p = os.path.join(root, fn)
    if not os.path.isfile(p) or os.path.getsize(p) > 30 * 1024 * 1024:
        continue
    b = open(p, "rb").read()
    found = [m.decode() for m in markers if m in b]
    if found:
        hits[fn] = found

with open(out, "a", encoding="utf-8") as f:
    f.write("\n\n## 关键标记共现（按文件）\n\n")
    for fn, found in hits.items():
        f.write("- **%s**: %s\n" % (fn, ", ".join(found)))
print("append done, files:", len(hits))
