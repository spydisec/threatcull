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

## Source keys

A custom Source can carry a key for a feed that needs an account (see
[Private feeds](sources.md#private-feeds)). ThreatCull needs the key itself at each Fetch, so it
can't store a hash. It stores the key in plain text in the database on the data volume, in a
table of its own. What protects it:

- **The data volume.** Whoever can read the volume or a full database backup can read the keys,
  as they can read the configuration, the password hashes and the session secret. ThreatCull
  creates the data directory with mode 0700, warns at start-up when other users can enter it, and
  writes full backups with mode 0600. Keep the volume and backup copies private. ThreatCull runs as one process with one database, so there is no separate secret
  store to hand the key to (and a key to encrypt it with would sit on the same volume).
- **Write-only in the interfaces.** After you save a key, no page, API response, log line, Run
  error, Output or configuration export shows it. The Sources page shows how the key is sent and,
  for a long key, its last 4 characters.
- **Same-origin only.** ThreatCull sends the key only to the scheme, host and port of the Source's
  URL, and never across a redirect to another site.

Rotate a key at the publisher if a copy of the volume or a full backup leaves your control.

To report a vulnerability, see [SECURITY.md](../../SECURITY.md).
