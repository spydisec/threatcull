---
title: Security
description: How the image is hardened, and how to run ThreatCull behind a TLS reverse proxy.
sidebar:
  order: 13
---

- **Hardening:** the image is built on [Docker Hardened Images](https://docs.docker.com/dhi/) (no
  shell or package manager inside) and runs as a non-root user. The compose file drops all Linux
  capabilities and blocks privilege escalation. It also works with `read_only: true` and
  `tmpfs: [/tmp]`: SQLite writes its temporary files to `/data`, so they don't use RAM.
- **Reverse proxy with TLS:** add
  `command: serve --host 0.0.0.0 --port 6969 --secure-cookies --trusted-proxy <proxy-ip>` to the
  service in `docker-compose.yaml`. Without Docker, pass the two flags to `serve`.

To report a vulnerability, see [SECURITY.md](../../SECURITY.md).
