---
title: Commands
description: The ThreatCull commands the other pages don't cover, in one list.
sidebar:
  order: 16
---

Every task in the web UI also has a command. The other pages show the commands for their own
topic; this page lists the rest. In Docker, run each one as
[How it behaves](how-it-behaves.md) shows. `threatcull --help`, or `threatcull <command> --help`,
lists every option.

## Sources

- `threatcull sources list` lists every Source with its state, last Fetch and key. Add
  `--enabled` to list only enabled ones.
- `threatcull sources enable <id>` and `threatcull sources disable <id>` turn a Source on or off.
- `threatcull sources add-custom --name <name> --url <url> --kind ip|domain` adds a custom
  Source. `--format` sets the format (`plain` by default, see [Formats](sources.md#formats)), and
  `--id` sets its id, which must start with `custom-` (by default ThreatCull makes one from
  `--name`). [Your own Sources](sources.md#your-own-sources) covers the other options.
- `threatcull fetch` fetches every enabled Source now, without a Compile. Name Source ids, as in
  `threatcull fetch <id> <id>`, to fetch only those; each must be enabled. It exits with code 1
  when a Fetch fails. Like `run` and `compile`, it refuses to start while ThreatCull runs: stop it
  first, or use **Run now** on the Runs page.

## The allowlist

- `threatcull allow add <value>` adds an IP, CIDR or domain. `--note <text>` adds a note, and
  `--mine` marks it as your own network.
- `threatcull allow remove <value>` removes an entry.
- `threatcull allow list` lists your entries.
- `threatcull allow import <file>` adds every value from a text or CSV file, one `value` or
  `value,note` per line. `--mine` marks them all as your own network.
- `threatcull allow detect` suggests your own addresses (see [First steps](first-steps.md)).

## Outputs and lookups

- `threatcull outputs list` lists every Output with its kind, format, lowest tier, minimum number of
  lists, cap and last count.
- `threatcull outputs rotate-token <name>` replaces an Output's Feed Token and prints the new one
  once. The old feed URL stops working at once.
- `threatcull lookup <value>` explains one IP, CIDR or domain, as the **Lookup** page does: its
  score, the Sources that list it, which of them count as one, the allowlist entry that covers it and
  the Outputs it would go into.

## Other pages

- Users and passwords: [Security](security.md#users-and-passwords)
- `compile` and `run`, and exit code 2: [When a Compile is blocked](outputs.md#when-a-compile-is-blocked)
- `config export` and `config import`: [Configuration](configuration.md#change-a-setting)
- `catalog show` and `catalog update`: [Sources](sources.md#keeping-it-up-to-date)
- `api-token`: [API](api.md#api-tokens)
- `backup`: [Back up and restore](backup-restore.md)
- `db compact`: [Sizing](sizing.md)
