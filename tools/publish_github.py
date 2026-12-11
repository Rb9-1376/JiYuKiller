#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""JiYuKiller → GitHub 发布助手（走 OpenSSL，不依赖 schannel）

用法：
    python tools/publish_github.py create-repo
    python tools/publish_github.py release
    python tools/publish_github.py status

Token 来源（按优先级）：
    1) 环境变量 GITHUB_TOKEN
    2) .tmp/ghtok.txt（本机凭据管理器导出的 git 凭据）
"""
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

OWNER = "Rb9-1376"
REPO = "JiYuKiller"
API = "https://api.github.com"
UA = "JiYuKiller-Publisher"
ROOT = pathlib.Path(__file__).resolve().parent.parent


def token() -> str:
    t = os.environ.get("GITHUB_TOKEN", "").strip()
    if t:
        return t
    p = ROOT / ".tmp" / "ghtok.txt"
    if p.exists():
        return p.read_text(encoding="ascii").strip()
    sys.exit("找不到 token：请设置 GITHUB_TOKEN 或写入 .tmp/ghtok.txt")


def call(method: str, url: str, data=None, ctype="application/json", raw: bytes | None = None):
    headers = {
        "Authorization": f"Bearer {token()}",
        "User-Agent": UA,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    body = None
    if raw is not None:
        body = raw
        headers["Content-Type"] = ctype
    elif data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = ctype
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            txt = r.read().decode("utf-8", "replace")
            return r.status, (json.loads(txt) if txt.strip() else {})
    except urllib.error.HTTPError as e:
        txt = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(txt)
        except Exception:
            return e.code, {"raw": txt}


def repo_exists() -> bool:
    code, _ = call("GET", f"{API}/repos/{OWNER}/{REPO}")
    return code == 200


def create_repo():
    if repo_exists():
        print(f"[=] 仓库已存在：https://github.com/{OWNER}/{REPO}")
        return
    code, d = call("POST", f"{API}/user/repos", {
        "name": REPO,
        "description": "机房反控制 + 局域网批量管理工具箱（极域 / 机房管理助手 / 传奇电子教室 / 联想智能云教室）· 测试版",
        "homepage": "",
        "private": False,
        "has_issues": True,
        "has_projects": False,
        "has_wiki": False,
        "auto_init": False,
    })
    if code in (200, 201):
        print(f"[OK] 仓库已创建：{d.get('html_url')}")
        print(f"     clone: {d.get('clone_url')}")
    else:
        print(f"[FAIL] 创建失败 {code}: {d}")


def release():
    ver = os.environ.get("JYK_VERSION", "3.2.0").strip()
    tag = f"v{ver}"
    notes = ROOT / "release" / f"RELEASE-NOTES-{tag}.md"
    if not notes.exists():
        notes = ROOT / "release" / "RELEASE-NOTES-v3.2.0.md"
    body = notes.read_text(encoding="utf-8") if notes.exists() else f"JiYuKiller {tag} 测试版"
    payload = {
        "tag_name": tag,
        "target_commitish": "main",
        "name": f"JiYuKiller {tag} —— 测试版（Beta）",
        "body": body,
        "draft": False,
        "prerelease": True,
    }
    code, d = call("POST", f"{API}/repos/{OWNER}/{REPO}/releases", payload)
    if code not in (200, 201):
        # 已存在则复用
        code2, ex = call("GET", f"{API}/repos/{OWNER}/{REPO}/releases/tags/{tag}")
        if code2 == 200:
            d = ex
            print(f"[=] Release 已存在，复用：{d.get('html_url')}")
        else:
            print(f"[FAIL] 创建 Release 失败 {code}: {d}")
            return
    else:
        print(f"[OK] Release 已创建（pre-release）：{d.get('html_url')}")

    rid = d["id"]
    rel_dir = ROOT / "release" / tag
    assets = sorted(rel_dir.glob("*.exe")) + sorted(rel_dir.glob("*.zip")) + sorted(rel_dir.glob("*.ps1")) + sorted(rel_dir.glob("*.bat"))
    assets.append(rel_dir / "SHA256SUMS.txt")
    assets.append(rel_dir / f"RELEASE-NOTES-{tag}.md")
    assets = [a for a in assets if a.exists()]
    if not assets:
        print(f"[!] 找不到发布包（release/{tag}/*.exe）")
        return

    _c, cur = call("GET", f"{API}/repos/{OWNER}/{REPO}/releases/{rid}/assets")
    cur_list = cur if isinstance(cur, list) else []
    existing = {a.get("name"): a for a in cur_list}

    CT = {".exe": "application/octet-stream", ".zip": "application/zip",
          ".ps1": "text/plain; charset=utf-8", ".bat": "text/plain; charset=utf-8"}

    for a in assets:
        # 校验和文件内容每次都会变：先删旧再传，避免"已存在跳过"
        if a.name == "SHA256SUMS.txt" and a.name in existing:
            call("DELETE", f"{API}/repos/{OWNER}/{REPO}/releases/assets/{existing[a.name]['id']}")
            print("[=] 已移除旧的 SHA256SUMS.txt，准备重传")
            existing.pop(a.name, None)
        if a.name in existing:
            print(f"[=] 附件已存在，跳过：{a.name}")
            continue
        url = f"https://uploads.github.com/repos/{OWNER}/{REPO}/releases/{rid}/assets?name={a.name}"
        ctype = CT.get(a.suffix.lower(), "text/plain")
        code, up = call("POST", url, raw=a.read_bytes(), ctype=ctype)
        if code in (200, 201):
            print(f"[OK] 上传：{up.get('name')} ({up.get('size'):,} B) -> {up.get('browser_download_url')}")
        else:
            print(f"[FAIL] 上传失败 {code}: {a.name} {up}")


def prune_assets():
    """删除 Release 上旧的打包 zip 附件（改用四个单文件 exe 后不再需要）。"""
    tag = "v3.0.0-beta.1"
    code, d = call("GET", f"{API}/repos/{OWNER}/{REPO}/releases/tags/{tag}")
    if code != 200:
        print(f"[FAIL] 取 release 失败 {code}: {d}")
        return
    rid = d["id"]
    _c, cur = call("GET", f"{API}/repos/{OWNER}/{REPO}/releases/{rid}/assets")
    for a in (cur if isinstance(cur, list) else []):
        if a.get("name", "").endswith(".zip"):
            c2, r = call("DELETE", f"{API}/repos/{OWNER}/{REPO}/releases/assets/{a['id']}")
            print(f"[{'OK' if c2 in (204, 200) else 'FAIL'}] 删除旧附件 {a['name']} {r if c2 not in (204, 200) else ''}")


def status():
    code, d = call("GET", f"{API}/repos/{OWNER}/{REPO}")
    print(f"repo: {code} " + (d.get("html_url") or str(d)))
    if code != 200:
        return
    c2, r = call("GET", f"{API}/repos/{OWNER}/{REPO}/releases")
    if isinstance(r, list) and r:
        for x in r:
            print(f"release: {x['tag_name']} prerelease={x['prerelease']} {x['html_url']}")
    else:
        print("release: 暂无")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    {"create-repo": create_repo, "release": release, "prune": prune_assets, "status": status}.get(cmd, status)()
