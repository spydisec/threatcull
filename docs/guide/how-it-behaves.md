---
title: How it behaves
description: Ranges, Frozen Sources, scheduling and running commands in Docker.
sidebar:
  order: 14
---

In Docker, run any `threatcull <command>` shown in these docs as
`docker exec threatcull threatcull <command>` while ThreatCull runs, or as
`docker compose run --rm threatcull <command>` when it is stopped.

- **Ranges:** Outputs list single IP addresses and domains. ThreatCull leaves CIDR ranges out,
  because one range can block many unrelated hosts, and the dashboard counts them among the
  removed entries, for example "5 ranges left out". Ranges on the allowlist still cover every address inside them.
- **Stale Sources:** a blocklist Source without a successful Fetch for 72 hours
  (`stale_after_hours`) stops counting until the next one works. The Sources page and the dashboard
  show it as **Stale**, or as **failed** when its last Fetch left an error.
- **Frozen Sources:** a blocklist Source whose list has not gained or lost an entry for 30 days
  (`frozen_after_days`) shows as **frozen** on the Sources page and the dashboard. Its entries still
  count; check the Source's URL and disable the Source if the publisher stopped updating it.
- **Scheduling:** `serve` runs each Fetch and Compile itself. `threatcull run`, `fetch` and
  `compile` refuse to start while `serve` runs on the same data directory, so don't schedule them
  from `cron` as well. While it runs, use **Run now** or **Force Compile** on the Runs page.
