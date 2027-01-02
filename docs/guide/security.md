---
title: Security
description: How the image is hardened, running behind a TLS reverse proxy, users and passwords, login limits and Source keys.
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

## Users and passwords

The web UI can't change a password or add a user, and ThreatCull reads
`THREATCULL_ADMIN_PASSWORD` only on the first start. Use the command line instead. To reset a
forgotten password:

```bash
docker compose run --rm threatcull user set-password admin
```

The command asks for the new password twice (12 or more characters) and signs the user out of
every web session. `user create <name>` adds a user, and `user list` lists them. Add
`--password-stdin` to `create` or `set-password` to read the password from one line of standard
input, for a script:

```bash
printf '%s\n' "$NEW_PASSWORD" | \
  docker compose run --rm -T threatcull user set-password admin --password-stdin
```

## Login limits

ThreatCull allows 5 failed logins in 5 minutes from one client address, then refuses logins from
it for up to 5 minutes. A successful login clears the count. An IPv6 client counts per /64.
Behind a reverse proxy, set `--trusted-proxy` (see above): without it, ThreatCull sees every login
come from the proxy, so all users share one budget.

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

## Addresses a list can reach

ThreatCull downloads lists from inside your network, so it checks the address of each connection,
redirects included:

- A Catalog list can't use a private address, such as your router's.
- A list you add yourself can, for example on your LAN or Tailscale, and one internal server may
  redirect to another.
- A redirect from a public site to another public site works. One to a private address is refused.
- Link-local addresses, which cloud providers use for credentials (`169.254.169.254`), are refused
  for every list.

A refused list shows as failed with the reason and keeps its previous entries.

Two cases fall outside the check. When `HTTP_PROXY` or `HTTPS_PROXY` is set, the proxy looks up the
address. And a list you add by name follows that name, so if its owner points the name at a private
address, ThreatCull connects there.

To report a vulnerability, see [SECURITY.md](../../SECURITY.md).
