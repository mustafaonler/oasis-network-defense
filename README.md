# OASIS — Network Defense & Multi-Agent Analysis

OASIS is a graduation project that detects suspicious activity in an isolated Docker network, blocks the source, and explains the decision in Turkish on a live dashboard.

**Rules control the firewall. AI agents review the evidence.** A slow or unavailable model never delays a block, and an agent cannot change the risk level or override a decision.

[Architecture](#architecture) · [Detection coverage](#detection-coverage) · [Quick start](#quick-start) · [Evaluation](#evaluation)

## Architecture

[![OASIS flowchart: traffic moves through the Docker gateway, from packet capture and rule-based detection to firewall enforcement, agent review, and the live dashboard.](docs/oasis_infographic.png)](docs/oasis_infographic.png)

1. **Observe.** A Python sensor uses Scapy to summarize traffic in five-second windows. A separate reader monitors failed SSH sign-ins.
2. **Detect.** The detector checks packet rates, distinct ports, destination counts, and activity across sources or time windows.
3. **Respond.** The responder checks the allowlist, selects a block duration based on risk and recent history, applies it through nftables, and records the outcome in SQLite.
4. **Explain.** The dashboard shows live traffic, active blocks, and the evidence behind each decision. An operator can request an unblock; only the responder can apply it.

> **Example:** A source probes 24 distinct TCP ports in five seconds, exceeding the 20-port threshold. With no recent blocks, it receives a five-minute block. A second scan after expiry but within the same hour raises the duration to 30 minutes. A third within that hour requires manual release.

## Detection coverage

OASIS distinguishes **13 security event types** across three families.

| Family | Events |
| --- | --- |
| Scanning (7) | TCP port, slow, stealth, ACK, UDP, horizontal, and distributed scans |
| Flooding (3) | SYN, ICMP, and UDP floods |
| Other signals (3) | Tripwire port access, ARP spoofing, and repeated SSH authentication failures |

## How the agents work

The `main` branch runs a specialist and an explainer. The [multi-agent branch](https://github.com/mustafaonler/oasis-network-defense/tree/multi-agent) adds a coordinated review that you can follow in the dashboard:

- The **coordinator** selects a specialist for the event type and retrieves a summary of recent blocks.
- The **specialist** and an **independent analyst** assess the evidence separately.
- A **local critic** compares both opinions against the rule evidence. The **explainer** summarizes the decision and flags disagreements for review.

Models receive numeric evidence and predefined categories, not IP addresses, usernames, raw logs, or packet contents. Without API credentials, local rules and templates remain available.

## Quick start

> [!WARNING]
> Use only in an isolated lab you control. OASIS modifies firewall rules inside the lab, and the optional demos generate attack traffic.

Install Docker with Compose **v2.24+**. The commands below start the coordinated multi-agent version without requiring an API key.

```sh
git clone --branch multi-agent https://github.com/mustafaonler/oasis-network-defense.git
cd oasis-network-defense
docker compose up -d --build
docker compose ps
```

Open the [live dashboard](http://127.0.0.1:8080). Select an event to inspect its rule evidence, block duration, and agent messages. Run `docker compose down` to stop the lab while keeping event history.

<details>
<summary>Enable Gemini or Anthropic reviews</summary>

Copy [.env.example](.env.example) to `.env` and set either `GEMINI_API_KEY` or `ANTHROPIC_API_KEY`. Keep the file private. Provider charges may apply.

If the multi-agent lab is already running, reload the coordinator:

```sh
docker compose up -d --force-recreate coordinator
```

</details>

## Evaluation

Detection and explanation quality are measured separately. In a blinded AI review of **15 unique cases**, 8 single-agent and 9 multi-agent explanations passed. The sample was too small to establish an advantage for either approach.

- [Experimental results](https://github.com/mustafaonler/oasis-network-defense/blob/multi-agent/docs/study/results.md) — detection metrics, review criteria, latency, and API costs
- [Lab guide](https://github.com/mustafaonler/oasis-network-defense/blob/multi-agent/docs/lab-notes.md) — network layout, demos, historical tests, and limitations
