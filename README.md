# 🪶 BlueFeather SOC Lab

**A one-laptop Security Operations Center.** I built a fictional company, attacked it inside an isolated lab, caught the attacker with a SIEM and honeytokens, wrote custom detection rules, turned on automatic defense, and built a local AI analyst that drafts incident reports. Then I measured where the AI got things wrong.

Everything runs on one MacBook Air (Apple M4, 16 GB) using free tools only.

> BlueFeather Technologies is fictional. The name comes from Krishna's blue complexion and his peacock feather. All attacks ran inside an isolated virtual lab against machines I own. Every "secret" in this project is a fake honeytoken.

## Results at a glance

| Metric | Result |
|---|---|
| Time for the attacker to guess a weak password (Round 1) | 56 seconds |
| Time from first login to stolen data | About 4 minutes |
| Attack stages detected | 8 of 10 before tuning, 9 of 10 after |
| Same attack with auto-defense on (Round 2) | Cut off after 11 tries in 5 seconds |
| AI analyst serious errors (v1, v2, v3) | 7, 2, 0 |

## Architecture

```mermaid
flowchart LR
    subgraph MAC["One MacBook Air M4, 16 GB"]
        K["attacker-kali<br/>192.168.64.6"]
        W["bf-web1<br/>192.168.64.4<br/>nginx, auditd, Wazuh agent"]
        S["bf-soc1<br/>192.168.64.3<br/>Wazuh manager, indexer, dashboard"]
        A["AI analyst on macOS<br/>Python and Ollama"]
    end
    K -->|"scan and password attack"| W
    W -->|"logs, file changes, audit events"| S
    S -->|"Active Response firewall block"| W
    A -->|"SSH tunnel, alert query"| S
```

| Machine | IP | Resources | Role |
|---|---|---|---|
| bf-soc1 | 192.168.64.3 | 4 CPU, 6 GB RAM, 50 GB disk | Ubuntu Server 24.04, Wazuh 4.14 all-in-one (manager, indexer, dashboard) |
| bf-web1 | 192.168.64.4 | 2 CPU, 2 GB RAM, 20 GB disk | Ubuntu Server 24.04, nginx, Wazuh agent, auditd. The company web server. |
| attacker-kali | 192.168.64.6 | 2 CPU, 2 GB RAM, 20 GB disk | Kali Linux. The attacker. |
| Mac (host) | 192.168.64.1 | Apple M4, 16 GB | UTM (QEMU), Ollama, the AI analyst |

![The three lab virtual machines in UTM on one MacBook Air](screenshots/04-lab-vms.png)

*Snapshots are taken before every big change, so any mistake can be rolled back.*

## What I built

1. **SIEM:** Wazuh collects system logs (journald), nginx logs, auditd events and file changes from bf-web1.
2. **Honeytokens:** three fake secret files (a password backup, AWS credentials and a payroll file). Nobody has a reason to open them, so any read is an alert. auditd watches the folder, and custom rule 100100 names the file and the program that read it.
3. **File integrity monitoring:** real-time watch on SSH key folders and cron tables.
4. **Custom detection rules:** six rules mapped to MITRE ATT&CK (see below).
5. **Automatic defense:** Wazuh Active Response blocks an attacking IP at the firewall for 5 minutes when brute-force rules fire.
6. **Hardening:** SSH limited to the admin account, root login off, at most 3 login tries per connection, and the secret folder limited to one group.
7. **AI SOC analyst:** a Python tool that pulls alerts from the Wazuh indexer and asks a local model (Ollama, qwen3.5:4b) to draft an incident report. Nothing leaves the laptop.

## Operation Peacock: the attack story

**Round 1 (auto-defense off):** the attacker scanned the web server, sprayed passwords against SSH, and broke into the `intern` account in 56 seconds. They tried to get admin rights (denied), read the honeytoken files, added a cron job and an SSH backdoor key, and copied all three secret files off the server.

![Honeytoken alerts in Wazuh: each secret file and the program that read it](screenshots/01-honeytoken-alerts.png)

**Round 2 (auto-defense on):** the same password attack, against the same weak password, was cut off after 11 tries in 5 seconds.

![Active Response blocking the attacker's IP, then lifting the block 5 minutes later](screenshots/03-auto-defense.png)

Full timeline, impact and response: [reports/incident-report-IR-2026-001.md](reports/incident-report-IR-2026-001.md)

## Detection engineering

| Rule | Level | Detects | MITRE ATT&CK |
|---|---|---|---|
| 100100 | 12 | A honeytoken file is read (names the file and the program) | T1552.001 Credentials In Files |
| 100110 | 10 | Nmap scripts probing the web server (at most one alert every 2 minutes) | T1595 Active Scanning |
| 100120 | 12 | An SSH key is added to `authorized_keys` | T1098.004 SSH Authorized Keys |
| 100121 | 10 | A cron job is created or changed (temporary files ignored) | T1053.003 Cron |
| 100130 | 10 | `intern` logs in with an SSH key (interns use passwords) | T1078 Valid Accounts |
| 100140 | 15 | A honeytoken is copied off the server over SFTP or SCP | T1048 Exfiltration Over Alternative Protocol |

![The custom detection rules firing during the replay](screenshots/02-custom-detections.png)

*The `tmp.qoLkES` row is a real false positive from crontab's temporary file. It is the reason rule 100121 was tuned.*

**How the rules were built and tested**
- Every rule change was validated with `wazuh-analysisd -t` before restarting the manager.
- Rules 100110 and 100130 were tested against sample log lines with `wazuh-logtest`.
- Rule 100100 was proven by real honeytoken reads, and rules 100120, 100121, 100130 and 100140 by a live replay of the attack steps.
- **Tuning:** rule 100121 first fired on crontab's own temporary files (`tmp.XXXXXX`). I fixed the pattern so only real cron tables match, instead of turning the rule off.

**Why these rules matter:** in Round 1 the cron job and the backdoor key only produced level 5 events, hidden among 325 events in 6 minutes. Rules 100120 and 100121 raise them to level 12 and 10.

## Detection coverage

| Attack stage | Round 1 | After custom rules |
|---|---|---|
| Port scan | ❌ | ❌ (needs a network sensor) |
| Web scan | ✅ 31151 | ✅ 31151, 100110 |
| Password spraying | ✅ 5712, 5551, 5763 | ✅ 5712, 5551, 5763 |
| Login after many failures | ✅ 40112 | ✅ 40112 |
| Attempt to get admin rights (sudo) | ⚠️ 5406 | ⚠️ 5406 |
| Honeytoken read | ✅ 100100 | ✅ 100100 |
| Cron job persistence | ⚠️ 554, 2832 | ✅ 100121 |
| SSH key persistence | ⚠️ 554 | ✅ 100120 |
| Login with the backdoor key | ❌ | ✅ 100130 |
| Data copied off the server | ⚠️ 100100 only | ✅ 100140 |

✅ detected and alerted, ⚠️ seen only as a low-level event, ❌ missed

## Incident response

The response followed the NIST incident response lifecycle:
- **Detection and analysis:** honeytoken and brute-force alerts; the full timeline rebuilt from the SIEM.
- **Containment and eradication:** removed the backdoor key and cron job, reset the `intern` password.
- **Recovery and hardening:** SSH lockdown, folder permissions, Active Response.
- **Lessons learned:** a Round 2 re-test, a coverage map, and the gaps listed below.

## AI SOC analyst

```
Wazuh indexer ──SSH tunnel──> Python: filter, group, compute facts ──> local AI model ──> draft report ──> human review
```

**Guardrails**
- Facts that matter (did data leave the server? what happened first?) are computed in code and handed to the AI as proven.
- Known false positives are removed before the AI sees them.
- A team notes file gives context (which IPs are ours, what was already fixed).
- Every report is marked "AI-drafted, human must review".

| Version | Serious errors | Biggest problem |
|---|---|---|
| v1 | 7 | Told us to block our own admin laptop |
| v2 | 2 | Claimed auto-defense prevented the theft (the theft happened 36 minutes before the first block) |
| v3 | 0 | 4 minor issues, caught in human review |

Full evaluation: [ai-analyst/EVALUATION.md](ai-analyst/EVALUATION.md)

## Gaps and next steps

- **Port scans are invisible to a log-based SIEM.** Next: add a network sensor such as Suricata.
- **Auto-defense only reacts to password guessing.** Next: consider Active Response on the exfiltration rule 100140.
- **The block lasts 5 minutes.** Next: a permanent block list for confirmed attackers.
- **SSH still accepts passwords.** Next: allow SSH keys only.
- **bf-web1 scored 47% on the CIS Ubuntu 24.04 benchmark** (Wazuh SCA) before the attack. Next: work through the failed checks.

## What I learned

- **Logs beat memory.** I didn't remember when I reset a password, so I proved it from the SIEM in 2 minutes.
- **An alert nobody sees doesn't help.** Level 5 events were there in Round 1, but buried.
- **Tune, don't mute.** A noisy rule gets a better pattern, not an off switch.
- **The AI drafts, the code proves the facts, the human signs off.**

## Repository layout

```
bluefeather-soc-lab/
├── README.md
├── wazuh-config/                       SIEM side (bf-soc1)
│   ├── local_rules.xml                 custom detection rules
│   ├── agent.conf                      log and file monitoring sent to agents
│   ├── audit-keys                      links the auditd key to the honeytoken rule
│   └── active-response.xml             automatic firewall block
├── bf-web1-config/                     web server side
│   ├── bluefeather-honeytoken.rules    auditd watch on the secret folder
│   ├── ossec-audit-snippet.xml         sends audit logs to Wazuh
│   └── 99-bluefeather-hardening.conf   SSH hardening
├── ai-analyst/
│   ├── bf_ai_analyst.py
│   ├── lab_context.md
│   └── EVALUATION.md
├── reports/
│   └── incident-report-IR-2026-001.md
├── evidence/                           raw alert export and the AI drafts v1 to v3
└── screenshots/
```

## Tools

UTM (QEMU), Ubuntu Server 24.04, Wazuh 4.14, auditd, nginx, Kali Linux, Ollama (qwen3.5:4b), Python 3

## Responsible use

All testing happened in an isolated lab on machines I own. This repository contains no real credentials.

---

Built by **Astha Patel** · [LinkedIn](https://www.linkedin.com/in/asthap23)
