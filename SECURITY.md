# 安全问题

发现安全漏洞时，请**不要**提公开的 issue。在本仓库的 **Security › Report a vulnerability** 里私下报告（GitHub 的私密漏洞报告），写明影响的版本、复现步骤和你看到的后果。

我们会在几天内回复，修好后发布新版本并在 Release 说明里致谢（你愿意的话）。

支持的版本：只有最新的版本会收到安全修复，请保持更新（`docker compose pull && docker compose up -d`）。

## 设计上的边界

- 服务端只存设备加密后的密文。拿到服务器、数据库或备份的人读不到笔记、文件名和库名，但能看到账号数、库数、文件大小和同步时间。
- 恢复密钥只在设备上，服务端没有，也无法帮你找回。
- 登录码、访问令牌、刷新凭证和只读钥匙在数据库里只存摘要。
- 设备丢了，在另一台设备上把它退出登录：它的登录和它新建的只读钥匙一起失效。只从库里移除它时，它新建的那个库的只读钥匙失效，但登录还在。

---

**Reporting a vulnerability:** please don't open a public issue. Use **Security › Report a vulnerability** on this repository (GitHub private vulnerability reporting). Only the latest release gets security fixes.
