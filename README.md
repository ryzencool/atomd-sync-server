# atomd 同步服务

把 [atomd](https://app.dinoai.fun/docs/atomd/) 的笔记库同步到你自己的服务器上。笔记、文件名和库名都在设备上加密后才上传，服务器和它的管理员都读不到内容。官方的 atomd Sync 也跑这份代码。

[English](README.en.md)

## 需要什么

- **一台装了 Docker 的机器**：NAS、小主机或云服务器，1 核、512 MB 内存够用。没有机器的话，可以部署到自己的 Cloudflare 账号，见 [cloudflare/](cloudflare/README.md)。
- **App 里的「自部署同步」**：atomd 连自己的服务器同步需要它。前 30 天免费试用，之后在 App 的 **设置 › 同步 › 方案** 里一次买断；订阅任意一档官方云也包含它。到期只暂停同步，设备上的文件不受影响。服务端本身免费、开源。

## 五分钟起服务

```sh
git clone --depth 1 https://github.com/ryzencool/atomd-sync-server.git
cd atomd-sync-server/deploy
cp .env.example .env && echo COMPOSE_FILE=compose.sqlite.yaml >> .env
docker compose up -d
docker compose logs sync   # 第一个登录码
```

然后在 App 里打开 **设置 › 同步**，选 **自己的服务器**，填地址和登录码。从公网访问要用 HTTPS，见 [SELF-HOSTING.md](SELF-HOSTING.md#https)。

## 文档

| | |
| --- | --- |
| [SELF-HOSTING.md](SELF-HOSTING.md) | 部署、加设备、对象存储（S3、R2、OSS…）、HTTPS、备份、升级、限制 |
| [cloudflare/](cloudflare/README.md) | 部署到 Cloudflare Workers（不用自己的机器） |
| [CHANGELOG.md](CHANGELOG.md) | 每个版本改了什么 |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | 代码怎么工作、怎么跑测试 |
| [protocol-v1.md](protocol-v1.md) | App 和服务端之间的接口 |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) | 参与开发 · 私下报告安全问题 |

## 许可证

AGPL-3.0-only，见 [LICENSE](LICENSE)。
