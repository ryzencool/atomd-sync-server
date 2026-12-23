# atomd sync server

Sync your [atomd](https://app.dinoai.fun/docs/atomd/) vaults through a server of your own. Notes, file names and vault names are encrypted on your devices before they leave them: the server and whoever runs it only ever see ciphertext. The official atomd Sync runs this same code.

[中文](README.md)

## What you need

- **A machine with Docker**: a NAS, a small home server or a VPS; 1 CPU and 512 MB of memory are enough. No machine? Deploy it to your own Cloudflare account instead: see [cloudflare/](cloudflare/README.md).
- **Own-storage sync in the app**: atomd needs it to sync through a server of your own. It starts with a free 30-day trial; after that, buy it once in the app under **Settings › Sync › Plan**, or get it with any atomd Sync subscription. When it ends, only syncing pauses; the files on your devices stay as they are. The server itself is free and open source.

## Up in five minutes

```sh
git clone --depth 1 https://github.com/ryzencool/atomd-sync-server.git
cd atomd-sync-server/deploy
cp .env.example .env && echo COMPOSE_FILE=compose.sqlite.yaml >> .env
docker compose up -d
docker compose logs sync   # the first sign-in code
```

Then in the app open **Settings › Sync**, choose **Your own server**, and enter the address and the code. Reaching it over the internet needs HTTPS: see [SELF-HOSTING.md](SELF-HOSTING.md#https).

## Documentation

The guides are in Chinese for now.

| | |
| --- | --- |
| [SELF-HOSTING.md](SELF-HOSTING.md) | Deploying, more devices, S3-compatible storage, HTTPS, backups, upgrades, limits |
| [cloudflare/](cloudflare/README.md) | Deploying to Cloudflare Workers |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each version |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | How the code works, running the tests |
| [protocol-v1.md](protocol-v1.md) | The API between the app and the server |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) | Contributing · reporting security issues privately |

## License

AGPL-3.0-only: see [LICENSE](LICENSE).
