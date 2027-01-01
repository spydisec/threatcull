---
title: First steps
description: Turn on Sources, get a feed URL, run the first Fetch and protect your own network.
sidebar:
  order: 4
---

1. On **Sources**, enable the Sources you want.
2. On **Outputs**, open **Token and minimum** under the Output you want, for example `ip-high`
   (high-confidence IPs as plain text). Tick **Confirm** and click **Rotate token**. When `serve` created the Outputs, as on a
   Docker install, it keeps their tokens out of the log, so there is no token you can read until
   you rotate one. ThreatCull shows the feed URL once, so copy it.
3. Click **Run now** on the dashboard. A run does a Fetch (downloads each enabled Source) and then a
   Compile (rebuilds every Output). Or wait for the schedule: each Source refreshes on its own
   interval, and the Outputs update every hour.
4. Test the feed URL, then add it as a blocklist URL in your firewall or DNS server.
   [Feed URLs](api.md#feed-urls) explains the address format.

   ```bash
   curl http://<server-ip>:6969/o/ip-high/<feed-token>
   ```

Then protect your own network: on the allowlist page, add your public addresses with **My network**
ticked, or run:

```bash
docker exec threatcull threatcull allow detect --public-ip --apply
```

Without `--apply` the command only lists candidates. `--public-ip` asks api.ipify.org for your
public IP. Inside a container, the command reads the container's own interfaces, gateway and DNS,
so only `--public-ip`, or **Detect my public IP** on the allowlist page, finds your address.
ThreatCull keeps these addresses out of every Output and warns you when a Source lists one.
