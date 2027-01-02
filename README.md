# ThreatCull

[![Release](https://img.shields.io/github/v/release/spydisec/threatcull?sort=semver)](https://github.com/spydisec/threatcull/releases/latest)
[![CodeRabbit Reviews](https://img.shields.io/coderabbit/prs/github/spydisec/threatcull?labelColor=171717&color=FF570A&label=CodeRabbit+Reviews)](https://coderabbit.ai)
[![Image scan](https://github.com/spydisec/threatcull/actions/workflows/image-scan.yml/badge.svg)](https://github.com/spydisec/threatcull/actions/workflows/image-scan.yml)
[![Container image](https://img.shields.io/badge/ghcr.io-spydisec%2Fthreatcull-2496ED?logo=docker&logoColor=white)](https://github.com/spydisec/threatcull/pkgs/container/threatcull)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: AGPL-3.0](https://img.shields.io/github/license/spydisec/threatcull)](LICENSE)
[![Ask DeepWiki](https://img.shields.io/badge/Ask-DeepWiki-20808D)](https://deepwiki.com/spydisec/threatcull)

ThreatCull is a self-hosted threat-feed compiler. It downloads public blocklists, drops duplicates,
private ranges and your own infrastructure, scores each indicator by how many lists name it,
and serves the result to your firewalls, DNS servers and SIEM.

It's for anyone who runs a firewall, DNS filter or SIEM and wants one curated blocklist instead of many
raw ones. ThreatCull ships no threat data and doesn't block traffic itself: your devices fetch its
lists.

```text
sources ──> drop duplicates, private ranges, your allowlist ──> score by source agreement ──> feed URLs
```

- [Catalog](docs/CATALOG.md) of public blocklist sources, plus your own sources (URL or local file)
- Built-in CDN allowlists, your own entries and your own allowlist URLs; mark your own network to
  get an alert when a source lists it
- Confidence tiers (high, medium, low) from the number of lists that agree, with near-identical lists
  counted once if you say so
- Outputs as plain, hosts, AdGuard, RPZ, CSV or JSON, each at its own URL, protected by a Feed
  Token (a secret in the URL)
- Web UI with a dashboard, lookup, run history and a built-in scheduler
- Works without internet access, and without a domain name or TLS certificate

A short tour of the web UI:

https://github.com/user-attachments/assets/d78a93ce-2fdb-4fbf-9664-20ed0162c54a

<table>
  <tr>
    <td width="33%" align="center">
      <a href="docs/images/dashboard-light.webp"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.webp"><img alt="Dashboard showing how the enabled lists become published Outputs, with confidence tiers and a trend" src="docs/images/dashboard-light.webp"></picture></a>
      <br><sub><b>Dashboard</b></sub>
    </td>
    <td width="33%" align="center">
      <a href="docs/images/sources-light.webp"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/sources-dark.webp"><img alt="Sources page listing each blocklist with its feed and status" src="docs/images/sources-light.webp"></picture></a>
      <br><sub><b>Sources</b></sub>
    </td>
    <td width="33%" align="center">
      <a href="docs/images/lookup-light.webp"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/lookup-dark.webp"><img alt="Lookup page showing the score and sightings for one domain" src="docs/images/lookup-light.webp"></picture></a>
      <br><sub><b>Lookup</b></sub>
    </td>
  </tr>
</table>

<sub>Click a screenshot to open it full size.</sub>

The full guide is on the [ThreatCull website](https://threatcull.com/docs/).

## Quick start

You need Docker with Compose on Linux, amd64 or arm64. Docker Desktop on Windows or macOS runs the
same image but isn't tested, and 32-bit ARM has no image. On a small host such as a Raspberry Pi,
read [Sizing](https://threatcull.com/docs/sizing/) first.

1. Download the compose file:

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/spydisec/threatcull/main/docker-compose.yaml
   ```

2. Set `THREATCULL_ADMIN_PASSWORD` in `docker-compose.yaml` (12 or more characters).
3. Start the container:

   ```bash
   docker compose up -d
   ```

4. Open `http://<server-ip>:6969` and log in as `admin`.

ThreatCull reads the password on the first start only, so you can clear it from the file
afterwards. Keep the `threatcull-data` volume the compose file creates, and don't mount a Windows
folder as `/data`: SQLite needs file locking those mounts don't provide, and the database can
corrupt. [Quick start](https://threatcull.com/docs/quick-start/) covers Portainer and the details.

Then follow [First steps](https://threatcull.com/docs/first-steps/) to enable Sources and point a
device at its first feed URL.

## Documentation

- Install and run: [Quick start](https://threatcull.com/docs/quick-start/),
  [Air-gapped install](https://threatcull.com/docs/air-gapped/),
  [Run without Docker](https://threatcull.com/docs/run-without-docker/),
  [Sizing](https://threatcull.com/docs/sizing/)
- Use it: [First steps](https://threatcull.com/docs/first-steps/),
  [Sources](https://threatcull.com/docs/sources/) (the Catalog and your own lists),
  [Scoring](https://threatcull.com/docs/scoring/), [Outputs](https://threatcull.com/docs/outputs/),
  [How it behaves](https://threatcull.com/docs/how-it-behaves/)
- Operate it: [Configuration](https://threatcull.com/docs/configuration/),
  [Upgrade](https://threatcull.com/docs/upgrade/),
  [Back up and restore](https://threatcull.com/docs/backup-restore/),
  [Security](https://threatcull.com/docs/security/)
- Automate it: [API](https://threatcull.com/docs/api/),
  [Commands](https://threatcull.com/docs/commands/)

The same pages live in [docs/guide/](docs/guide/) and change in the same pull request as the code.
## Development

To set up a development checkout and run the checks:

```bash
make setup   # dependencies, git hooks and Vale styles
make check   # lint, prose, types, UI bundle (needs Node), tests and security checks, as in CI
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for reporting issues and suggesting changes,
[SECURITY.md](SECURITY.md) to report a vulnerability, and [CHANGELOG.md](CHANGELOG.md) for what
changed in each release.

## Threat data and terms

ThreatCull ships no threat data. Each install downloads its enabled Sources directly from their
publishers, and you decide which Sources to use. The Sources page links each Source to its
publisher's list, so you can see who publishes it and follow their terms.
[docs/CATALOG.md](docs/CATALOG.md) lists every Source.

## Licence

[GNU AGPL-3.0](LICENSE)
