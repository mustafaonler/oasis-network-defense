# OASIS — Network Defense Lab

OASIS detects **13 types of security events** in an isolated Docker network.
It monitors traffic and SSH logs, blocks suspicious sources with nftables,
and explains each decision in Turkish on a live dashboard.

**Rules control the firewall. AI agents only review decisions.**
The lab runs without an API key.

### Run locally

Requires Docker with Compose v2.24+. Use only in an isolated lab you control.

```sh
git clone https://github.com/mustafaonler/oasis-network-defense.git
cd oasis-network-defense
docker compose up -d --build
```

Open the [dashboard](http://127.0.0.1:8080) to inspect alerts and active blocks.
Stop the lab with `docker compose down`.

### Explore

- [Multi-agent version](https://github.com/mustafaonler/oasis-network-defense/tree/multi-agent) — coordinated reviews and event traces
- [Evaluation results](https://github.com/mustafaonler/oasis-network-defense/blob/multi-agent/docs/study/results.md) — detection, explanation quality, and API costs
- [Full lab guide](https://github.com/mustafaonler/oasis-network-defense/blob/884f70bec3ae8b960ad9d26cf991adfceb42ba1f/README.md) — architecture, configuration, and demos
