# GitHub 发布指南

交付目录已按源码仓库组织，包含许可证、文档、测试和 CI。它没有自动创建或上传 GitHub 远程仓库，也没有使用任何账号令牌。

## 发布前

```powershell
python -m unittest discover -s tests -v
python -m armguard validate
python -m armguard demo
git status --short
git diff --cached --stat
```

确认没有密钥、CA 私钥、现场地址、生产事件、设备凭据和个人信息。默认忽略 `runtime/`、`secrets/`、`config/site.toml`、`*.key`、`*.pem` 和 `*.token`；忽略规则不能阻止有意使用 `git add -f`，也不能撤回已经公开的凭据。

本项目以 `0.1.0` 原型发布，发布描述必须保留：模拟已验证；真实控制器、网络策略实机、功能安全认证与停止距离尚未验证。不要宣传“所有品牌已支持”或“100% 防入侵”。

## 创建并推送仓库

推荐 GitHub 仓库名 `armguard-ot`，描述：`工业机器人网络白名单、可信事件监测与锁定停机请求（默认模拟，多品牌网关集成）`。在 GitHub 创建空仓库后使用：

```powershell
git init -b main
git add .
git commit -m "Initial ArmGuard OT defensive monitoring project"
git remote add origin https://github.com/YOUR_ACCOUNT/armguard-ot.git
git push -u origin main
```

若已交付 `.git` 本地仓库，不必重复初始化。若尚未配置提交身份，请使用自己的姓名和邮箱设置后再提交；不要把示例账号当作真实地址。

推送后检查 GitHub Actions。工作流配置 Windows/Linux 和 Python 3.11/3.12/3.13；是否在 GitHub 实际通过，以远程运行结果为准。建议启用分支保护与私密漏洞报告，在公开发布前进行独立代码审查。

## 本地源码发布包

交付目录的 `发布包/` 内包含源码 ZIP、wheel 和 SHA-256 校验清单。源码 ZIP 不包含运行日志、密钥、虚拟环境或 `.git` 历史，可用作本地备份或 GitHub release 附件。解压后仍应按本指南初始化自己的仓库。

更新文档和版本后，先重新生成说明书，再复核并暂存公开文件，最后打包：

```powershell
python scripts/build_manual.py
git add .
python scripts/release.py
```

脚本仅收集 Git 索引中的路径，并额外拒绝常见机密路径；仍需人工检查内容本身。若要附带更新后的 wheel，先重新构建到 `runtime/wheels/`。`发布包/` 被 Git 忽略，避免二进制产物递归进入源码包。

## 发布版本

当前版本变更见 `CHANGELOG.md`。根据实际测试结果整理 release notes，再创建标签：

```powershell
git tag v0.1.0
git push origin v0.1.0
```

GitHub 会提供标签对应的源码下载。若需要 wheel / sdist，可在隔离虚拟环境安装构建工具后运行：

```powershell
python -m pip install build
python -m build
```

发布 Python wheel 不等于机器人现场产品交付。真实网关、安全回路、设备配置与现场测试记录应按组织流程单独管理，且不要公开敏感现场配置。
