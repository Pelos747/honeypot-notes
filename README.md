# Honeypot notes

Short write-ups of real attacks seen on an internet-facing honeypot: how they get in, what they install, and how to detect them.
Each note has a summary in Spanish and the technical detail in English.

Notas breves sobre ataques reales vistos en un honeypot expuesto a internet: cómo entran, qué instalan y cómo detectarlos.
Cada nota tiene un resumen en español y el detalle técnico en inglés.

| Date | Note | Topic |
|---|---|---|
| 2026-12-30 | [Apache CVE-2021-42013 → "systemd-netd" multi-arch loader](notes/2026-12-30-apache-cve-2021-42013-netd-loader.md) | initial access, Linux persistence, LD_PRELOAD rootkit, polymorphic payloads |
| 2026-12-30 | [72,000 RDP attempts in 26 hours: the `mstshash` cookie](notes/2026-12-30-rdp-bruteforce-mstshash.md) | RDP brute force, detection |

Indicators (hashes, paths, IPs) are in [`iocs/`](iocs/) and detection rules in [`yara/`](yara/), also deployed on [YARAify](https://yaraify.abuse.ch/user/52246/) for live hunting. URLs in the notes are defanged (`hxxp://`).

## Method

- Sensor: a [Beelzebub](https://github.com/beelzebub-labs/beelzebub) honeypot on a VPS emulating SSH, Telnet, HTTP, RDP, MySQL,
  Redis, the Docker API, Elasticsearch and Ollama.
- Malware is downloaded by an isolated, unprivileged account behind its own firewall and **never executed**; analysis is
  static (reading scripts, hashes, file headers).
- Samples and URLs are shared with URLhaus, MalwareBazaar, ThreatFox and VirusTotal; attacker IPs with AbuseIPDB,
  CrowdSec, blocklist.de and SANS DShield.

Related: [honeypot-blocklist](https://github.com/Pelos747/honeypot-blocklist) (daily IP blocklist) ·
[honeypot-wordlists](https://github.com/Pelos747/honeypot-wordlists) (passwords the bots try).

Text: CC BY 4.0. Indicators: CC0.
