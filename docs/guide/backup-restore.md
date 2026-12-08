---
title: Back up and restore
description: Export the configuration, back up the whole database, and restore either one.
sidebar:
  order: 11
---

ThreatCull has two kinds of backup. Keep ThreatCull's address stable (a DHCP reservation or a local
DNS name), because feed URLs contain it.

## Configuration backup (recommended)

Export the configuration to a file:

```bash
docker compose run --rm -T threatcull config export > threatcull-config.yaml
```

**Settings > Configuration file > Export configuration** in the web UI does the same. The file holds
settings, Source choices, custom Sources, the allowlist (including My network), Outputs, and the
hashes of your Feed Tokens and API tokens (for scripts, see [API](api.md)). It never holds passwords,
raw tokens, the keys of custom Sources or threat data.

A custom Source with a key appears with a `key` entry that says how ThreatCull sends the key
(header or query parameter, and its name), without the key. Importing the file never changes a
key ThreatCull already stores. On a fresh install, such a Source stays disabled until you add its
key again on the Sources page or with `threatcull sources set-key` (see
[Private feeds](sources.md#private-feeds)), then enable it. Until then, an export from that
install keeps the Source's `key` entry, so the next import asks for the key too.

To restore on a fresh install, start it once so the `admin` user exists. If API tokens belonged to
users other than `admin`, create those users too. Then import the file with `--restore-tokens`:

```bash
docker compose run --rm -T threatcull config import --restore-tokens - < threatcull-config.yaml
```

The command restores Feed Tokens and API tokens. In the web UI, tick **Restore Feed Tokens from the
file** on the **Settings** page and import the file: it restores Feed Tokens only, and API tokens
need the command above. Old feed URLs keep working, so your devices keep fetching their Outputs. The
Outputs stay empty until the next Compile, so click **Run now**.

Without `--restore-tokens` or the tick box, an import never adopts the hashes in the file, so
importing a file someone else shared gives them no access.

Once everything works, rotate your Feed Tokens on the Outputs page and update each device. Rotating
retires the Feed Token hashes stored in the backup file, which matters most if others may have seen
the file. To retire the API token hashes, revoke the API tokens and create new ones.

## Full database backup (optional)

This copies the whole database. It works while ThreatCull runs:

```bash
docker compose run --rm threatcull backup create
```

The command prints the file's path, for example `/data/backups/threatcull-20261102T092437Z.db`.
Copy the file out of the container into the current folder:

```bash
docker compose cp threatcull:/data/backups/threatcull-20261102T092437Z.db .
```

To restore on the same host, stop ThreatCull, restore the file, then start it again:

```bash
docker compose stop
docker compose run --rm threatcull backup restore /data/backups/threatcull-20261102T092437Z.db
docker compose start
```

To restore on a new host, put the backup file next to `docker-compose.yaml`, make it readable by the
image's user, and mount it into a one-off container. Run this before you first start ThreatCull, or
after `docker compose stop`:

```bash
chmod 644 threatcull-20261102T092437Z.db
docker compose run --rm -v "$PWD/threatcull-20261102T092437Z.db:/restore.db:ro" threatcull backup restore /restore.db
docker compose up -d
```

The backup file is private (mode 0600), so the image's user can't read it until you run
`chmod 644`. Restore copies it into the volume, so delete your copy or set it back with `chmod 600`
afterwards.

A full backup is a copy of the database, so it holds everything the database holds: password and
token hashes, and the keys of custom Sources in plain text. Keep it as private as the data volume.
A restore brings the keys back with everything else.

Restore refuses to run while ThreatCull runs. It checks the file first, refuses a backup from a
newer ThreatCull, and keeps a safety copy of the current database as
`/data/backups/pre-restore-…db`. Because the ThreatCull container must be stopped, `docker exec`
into it can't work. Use `docker compose run --rm`, which starts a one-off container as the image's
own user.

## What neither backup holds

The Catalog update, the `imports/` folder and the session secret live outside the database. Get
the Catalog update again with **Check for updates** on the Sources page, or upload the Catalog file
if you are offline. Copy the data directory's `imports/` folder across by hand. The session secret
isn't backed up, so everyone logs in again after a restore on a new host.

Neither backup holds the published Output files. After a full restore, click **Run now** so the next
Compile rebuilds them.
