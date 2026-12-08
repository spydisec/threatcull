---
title: First steps
description: Turn on Sources, get a feed URL, run the first Fetch and protect your own network.
sidebar:
  order: 4
---

1. On **Sources**, enable the Sources you want.
2. On **Outputs**, tick **Confirm** and click **Rotate token** on the Output you want, for
   example `ip-high` (high-confidence IPs as plain text). A new install has no token you can read
   until you rotate one. ThreatCull shows the feed URL once, so copy it.
3. Click **Run now** on the dashboard. A run does a Fetch (downloads each enabled Source) and then a
   Compile (rebuilds every Output). Or wait for the schedule: each Source refreshes on its own
   interval, and the Outputs update every hour.
4. Test the feed URL, then add it as a blocklist URL in your firewall or DNS server.
   [Feed URLs](api.md#feed-urls) explains the address format.

   ```bash
   curl http://<server-ip>:6969/o/ip-high/<feed-token>
   ```

Then protect your own network: on the allowlist page, add your public addresses with **My network**
ticked, or run `threatcull allow detect --apply`. Without `--apply` the command only lists
candidates; add `--public-ip` to also ask api.ipify.org for your public IP. ThreatCull keeps these
addresses out of every Output and warns you when a Source lists one.
