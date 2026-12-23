# 参与开发

欢迎提 issue 和 pull request。

- **问题和建议**：先搜一下已有的 issue；报 bug 时附上服务端版本（`atomd-sync-server --version`）、数据库（SQLite 或 PostgreSQL）、文件存在哪（本机或哪家对象存储），以及 `docker compose logs sync` 里相关的几行（去掉密钥和地址）。
- **代码**：提交前跑 `cargo clippy --all-targets -- -D warnings` 和 `cargo test`；改到 PostgreSQL 的部分时，按 [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md#测试) 里的方法跑一遍 PostgreSQL 测试。改了接口就同时改 [protocol-v1.md](protocol-v1.md)。
- **数据库**：每条语句按 PostgreSQL 的 SQL 写，SQLite 的写法由 `src/db.rs` 改写；表结构的改动两边各加一个迁移（`migrations/postgres/`、`migrations/sqlite/`），已发布的迁移不再修改。

## 开发者原创声明（DCO）

本项目以 AGPL-3.0-only 发布，你的贡献也以同样的许可证授权。每个提交需要带一行签名，表示你有权以此许可证提交这段代码（[Developer Certificate of Origin](https://developercertificate.org/)）：

```
Signed-off-by: 你的名字 <你的邮箱>
```

`git commit -s` 会自动加上。

## 仓库的来历

这个仓库由 atomd 主仓库里的 `sync-server` 目录同步过来，发布时整体更新。合并的 pull request 会先搬回主仓库，再随下一次同步出现在这里，所以提交历史会和你的提交不完全一样，作者署名会保留在 Release 说明里。

---

**English:** issues and pull requests are welcome. Run `cargo clippy --all-targets -- -D warnings` and `cargo test` before sending one, and sign off each commit (`git commit -s`, [DCO](https://developercertificate.org/)). This repository mirrors the `sync-server` folder of the atomd monorepo: merged changes are applied there and appear here with the next release.
