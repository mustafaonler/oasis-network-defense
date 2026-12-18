# OASIS — Multi-Agent Network Defense

OASIS is a network defense prototype built for a graduation project. It monitors
traffic and SSH logs in an isolated Docker lab, detects **13 types of security
events**, and blocks suspicious sources with nftables.

**Rules decide what to block. AI agents explain why.** The firewall never waits
for a model response, and agents cannot change the risk level or undo a block.

## Quick start

> **Lab use only.** OASIS changes firewall rules, and its demo generates attack
> traffic. Use the supplied Docker lab on a machine you control.

Requires Docker with Compose **v2.24+**. No API key is required.

```sh
git clone --branch multi-agent https://github.com/mustafaonler/oasis-network-defense.git
cd oasis-network-defense
docker compose up -d --build
docker compose ps
```

Open the [live dashboard](http://127.0.0.1:8080) to inspect traffic, alerts,
active blocks, and each agent's assessment. Select an event to see its review
history. The dashboard can request an unblock; the responder validates it.

To stop the lab and retain event history, run `docker compose down`.

<details>
<summary>Enable AI reviews (optional)</summary>

Copy [.env.example](.env.example) to `.env` and set either `GEMINI_API_KEY` or
`ANTHROPIC_API_KEY`. If the lab is running, apply the change with
`docker compose up -d --force-recreate coordinator`. Provider charges may apply.

Models receive numeric evidence and predefined categories, not IP addresses,
usernames, packet contents, or raw logs. Without credentials, OASIS uses
local rules and explanation templates.

</details>

## How it works

1. **Observe.** A Python sensor uses Scapy to summarize traffic in five-second
   windows. A separate log reader tracks failed SSH sign-ins.
2. **Detect and respond.** Rules assign risk. The responder uses nftables to
   enforce blocks and SQLite to record decisions. Risk and repeat offenses
   determine the duration: 5 minutes, 30 minutes, or until manual release.
3. **Review.** A coordinator routes each block to a specialist and an independent
   analyst. A local critic checks their assessments against the evidence.
   The dashboard shows the result and a Turkish explanation.

| Event family | Coverage |
| --- | --- |
| Scans | Port, slow, stealth, ACK, UDP, horizontal, distributed |
| Floods | SYN, ICMP, UDP |
| Other events | Tripwire port access, ARP spoofing, repeated SSH authentication failures |

## Evaluation

The project evaluates **detection** and **explanation quality** separately.
In a blinded review of 15 unique cases, 8 single-agent and 9 multi-agent
explanations passed. This small sample does not establish a multi-agent advantage.
External traffic results are specific to each capture, not production accuracy.

- [Detection results, blinded review, and API costs](docs/study/results.md)
- [Evaluation methodology](docs/evaluation.md)
- [Lab setup, demos, test history, and limitations](docs/lab-notes.md)
