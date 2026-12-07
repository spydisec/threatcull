---
title: Quick start
description: Install ThreatCull with Docker Compose or Portainer and log in.
sidebar:
  order: 2
---

You need Docker with Compose. The image is published for amd64 and arm64. On a small host such as a
Raspberry Pi, read [Sizing](sizing.md) first. Platform support:

| Platform | Status |
| --- | --- |
| Docker on Linux, amd64 or arm64 (servers, VMs, a Raspberry Pi with a 64-bit OS) | Supported and tested |
| Docker Desktop on Windows (WSL 2) or macOS | Runs the same Linux image; not tested |
| 32-bit ARM, such as 32-bit Raspberry Pi OS | Not supported: no image is published |
| Windows without Docker | Not supported: use Docker Desktop or WSL 2 |

The compose file you download below stores data in a named volume, `threatcull-data`. Keep it,
especially on Docker Desktop. Don't mount a Windows folder (such as `C:\threatcull`) as `/data`: the
SQLite database needs file locking that such mounts don't provide reliably, and the database can
lock up or corrupt.

To start ThreatCull:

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

ThreatCull reads the password on the first start only; you can clear it from the file afterwards.

**Portainer:** go to **Stacks > Add stack**, paste the contents of `docker-compose.yaml`, set the
password, then click **Deploy**.

Next: [First steps](first-steps.md). Without internet access, see [Air-gapped install](air-gapped.md).
