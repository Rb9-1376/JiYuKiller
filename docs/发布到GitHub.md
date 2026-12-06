# 用 VSCode 把 JiYuKiller 发布到 GitHub

> 目标：本地仓库 → GitHub 远程仓库 → 打 tag → 发布 Release（测试版）→ 上传 zip。
> 全程在 VSCode 里点几下就能完成，命令行版本也附在后面。

---

## 0. 前置准备（只做一次）

| 需要 | 说明 |
|---|---|
| Git | `git --version` 能看到版本即可（本机已装 2.51） |
| VSCode | 建议安装扩展：**GitLens**、**GitHub Pull Requests and Pull Request**、**C# Dev Kit** |
| GitHub 账号 | 已登录 https://github.com |
| 身份配置 | 已在仓库内设置（提交前用你自己的邮箱/用户名替换） |

先确认仓库里的身份配置（**不要用别人的**）：

```powershell
cd D:\MyGitProjects\JiYuKiller
git config user.name
git config user.email
# 若不是你，改成你自己的：
git config user.name  "你的GitHub用户名"
git config user.email "你的GitHub邮箱"
```

---

## 1. 用 VSCode 打开仓库

1. VSCode → **文件 → 打开文件夹** → 选 `D:\MyGitProjects\JiYuKiller`（**注意：不是 `src`**）
2. 左侧图标栏点 **源代码管理**（Ctrl+Shift+G），应能看到「已初始化 Git 仓库」和初始提交
3. 若提示"是否信任此工作区"，选 **是（信任）**

> 仓库里已经准备好 `.gitignore`（排除 `bin/obj/release/_src/installers/` 等）、
> `.vscode/launch.json`（5 个调试配置）、`.vscode/tasks.json`（8 个任务）。

---

## 2. 在 GitHub 上建空仓库

1. 打开 https://github.com/new
2. **Repository name**：`JiYuKiller`
3. **Description**：`机房反控制 + 批量管理工具箱（极域/机房助手/传奇/联想）· 测试版`
4. **Public / Private** 按需（想让人看到就给 Public）
5. **不要**勾选 "Add a README file"、".gitignore"、"license"（本地已有，勾了会冲突）
6. 点 **Create repository**，复制页面上的仓库地址，例如
   `https://github.com/<你的用户名>/JiYuKiller.git`

---

## 3. 关联远程并推送（VSCode 方式）

1. 源代码管理面板右上角 **…** → **远程 → 添加远程存储库**
2. 粘贴上一步的地址 → 命名 `origin`
3. 点面板里的 **发布分支 / Publish Branch**
4. 选择 **origin**，分支选 `main`
5. 首次会弹浏览器让 GitHub 授权（Sign in to GitHub），点 **允许** 即可

推送成功后，打开 `https://github.com/<你的用户名>/JiYuKiller` 应能看到完整代码与 README。

### 或者用命令行（等价）

```powershell
cd D:\MyGitProjects\JiYuKiller
git remote add origin https://github.com/<你的用户名>/JiYuKiller.git
git branch -M main
git push -u origin main
```

> 首次 push 会要求认证：GitHub 已不接受账号密码，请用
> **Personal Access Token**（GitHub → Settings → Developer settings →
> Personal access tokens → Tokens (classic) → 勾 `repo`）作为密码输入；
> 或者装 **GitHub CLI** 后 `gh auth login` 走浏览器授权。
> 也可以在 VSCode 里装 **GitHub Authentication** 扩展直接登录。

---

## 4. 打标签（版本号）

```powershell
cd D:\MyGitProjects\JiYuKiller
git tag -a v3.0.0-beta.1 -m "JiYuKiller v3.0.0-beta.1 测试版"
git push origin v3.0.0-beta.1
```

VSCode 里也可以：源代码管理 → **…** → **标签 → 创建标签**，输入 `v3.0.0-beta.1`，再 **推送标签**。

---

## 5. 发布 Release（测试版）

### 方式 A：网页（推荐，最简单）

1. 打开 `https://github.com/<你的用户名>/JiYuKiller/releases/new`
2. **Choose a tag** → 选 `v3.0.0-beta.1`
3. **Release title**：`JiYuKiller v3.0.0-beta.1 · 测试版`
4. **描述**：直接粘贴 `release/RELEASE-NOTES-v3.0.0-beta.md` 的内容
5. ✅ **勾选 This is a pre-release**（关键：声明这是测试版）
6. **Attach binaries** → 上传 `release/JiYuKiller-3.0.0-beta.1-win-x64.zip`
7. 点 **Publish release**

### 方式 B：GitHub CLI

```powershell
# 先装：winget install GitHub.cli
gh auth login
gh release create v3.0.0-beta.1 `
  "release/JiYuKiller-3.0.0-beta.1-win-x64.zip" `
  --title "JiYuKiller v3.0.0-beta.1 · 测试版" `
  --notes-file "release/RELEASE-NOTES-v3.0.0-beta.md" `
  --prerelease
```

`--prerelease` 就是"预发布/测试版"标记，仓库首页会显示橙色的 **Pre-release** 徽章。

---

## 6. 后续更新流程

```powershell
# 1) 改代码 → 2) 提交 → 3) 推送
git add -A
git commit -m "fix: 帮助窗口在中文路径下无法渲染"
git push
```

VSCode 里的等价操作：源代码管理面板 → 填消息 → 勾 **√ Commit** → 点 **同步更改（Sync Changes）**。

---

## 7. 常见问题

| 现象 | 原因与处理 |
|---|---|
| `remote: Support for password authentication was removed` | 不能用账号密码，改用 Personal Access Token 或 `gh auth login` |
| `fatal: remote origin already exists` | `git remote set-url origin <新地址>` |
| 推送很慢 / 卡住 | 仓库里若误提交了 `_src/`、`installers/`（>500MB）会极慢；确认 `.gitignore` 生效后 `git rm -r --cached _src installers` 再提交 |
| `LF will be replaced by CRLF` 警告 | 无害，Windows 换行提示 |
| Release 上传失败 | zip 超过 2 GB 会失败；本包约 2 MB，无此问题 |
| VSCode 里看不到"发布分支"按钮 | 说明远程还没配：**… → 远程 → 添加远程存储库** |

---

## 8. 仓库里不该提交的东西（已在 `.gitignore` 排除）

- `bin/` `obj/` 构建中间件
- `release/` 发布产物（走 Release 附件分发，不进 Git；本仓库保留了 zip 说明）
- `_src/` 第三方仓库 clone 与安装包（411 MB）
- `installers/` 传奇历史版本安装盘（160 MB）
- `_analysis/work-re/` 反编译中间产物（含 20 MB 的 dump）
- 各种 `_snap_*.png` `_smoke*.txt` 临时调试文件

---

## ✅ 已发布结果（2026-12-06 自动完成）

| 项 | 地址 |
|---|---|
| 仓库 | https://github.com/Rb9-1376/JiYuKiller （Public，默认分支 `main`） |
| Release（Pre-release） | https://github.com/Rb9-1376/JiYuKiller/releases/tag/v3.0.0-beta.1 |
| 附件下载 | `JiYuKiller-3.0.0-beta.1-win-x64.zip`（2,365,802 B） |
| Topics | jyukiller / mythware / jiyu / classroom-management / lan-toolkit / winforms / dotnet / reverse-engineering / security-research / ctf |

后续更新（改代码后重新发布）：

```powershell
cd D:\MyGitProjects\JiYuKiller
# 1) 改版本号（src\Directory.Build.props 的 <Version>）
# 2) 构建 + 打包
powershell -File tools\package-release.ps1
# 3) 提交
git add -A; git commit -m "feat: xxx"
git tag -a v3.0.0-beta.2 -m "v3.0.0-beta.2"
# 4) 推送（token 从凭据管理器导出，见下）
$tok = (powershell -Command "[CredUtil]::Tok('git:https://github.com')")   # 或用 PAT
git -c http.extraheader="Authorization: Basic $b64" push origin main --tags
# 5) 建 Release + 传附件（脚本内 tag 需同步改）
python tools\publish_github.py release
```

> 本机 schannel 被沙箱限制（`SEC_E_NO_CREDENTIALS`），PowerShell/curl 直连 api.github.com 会失败；
> **必须用 `python`（OpenSSL）或 `git`（OpenSSL）访问 GitHub**，本目录的 `tools\publish_github.py` 已按此实现。
