# Incident Report IR-2026-001: Operation Peacock

**Company:** BlueFeather Technologies (a fictional company in my home lab)
**Prepared by:** Astha Patel, SOC Analyst
**Date of incident:** 2026-12-09 (all times US Eastern)
**Status:** Closed
**Severity:** High (account takeover, persistence, data theft)
**How this report was made:** The first draft was written by the BlueFeather AI SOC Analyst (v3, qwen3.5:4b running locally). A human analyst checked every line against the SIEM and corrected it. See section 9.

> This was a controlled exercise. All machines are lab VMs on one laptop, and every "secret" file is a fake honeytoken. No real data was involved.

## 1. Executive summary

On 2026-12-09 an attacker at 192.168.64.6 guessed the weak password of the `intern` account on the web server `bf-web1` in 56 seconds. Over the next 4 minutes they tried and failed to get admin rights, browsed a folder of secret files, stole three of them over SFTP, and left two ways back in: a scheduled task and an SSH backdoor key.

The SIEM raised alerts for 8 of 10 attack stages as they happened, but the two backdoors only produced low-level (level 5) events that are easy to miss. Nothing stopped the attack, because automatic defense was not turned on yet. The SOC turned on auto-defense and re-ran the same attack while the weak password was still in place. It was cut off after 11 tries in 5 seconds. The SOC also removed the backdoors, reset the password, and locked down SSH and the secret folder.

Because the stolen files were honeytokens, no real data was lost. In a real company, every credential in those files would have to be treated as leaked.

## 2. Systems involved

| System | IP | Role |
|---|---|---|
| bf-web1 | 192.168.64.4 | Web server (Ubuntu 24.04, nginx). The target. |
| bf-soc1 | 192.168.64.3 | Wazuh 4.14 SIEM (manager, indexer, dashboard) |
| attacker-kali | 192.168.64.6 | Attacker (Kali Linux with nmap and hydra) |
| SOC admin Mac | 192.168.64.1 | Host laptop. Authorized admin activity only. |

## 3. Timeline

### Round 1: the breach (auto-defense off)

| Time | What happened | Detected by | MITRE ATT&CK |
|---|---|---|---|
| 14:34:52 to 14:34:53 | Web scan: 22 HTTP 400 errors in under a second | Rule 31151 (level 10) | T1595 Active Scanning |
| 14:35:45 | Password spraying against SSH begins | Rules 5712, 5551 and 5763 (level 10) | T1110.003 Password Spraying |
| 14:36:41 | Hydra finds the `intern` password (56 seconds after spraying began) | Rule 40112 (level 12) | T1078 Valid Accounts |
| 14:38:19 | Attacker logs in to a shell as `intern` | Rule 40112 (level 12) | T1078 Valid Accounts |
| 14:38:49 | Attacker runs `sudo -l` to try for admin rights. Denied. | Rule 5406 "Command not allowed" (level 5) | Discovery (TA0007) |
| 14:39:15 | Attacker lists the secret folders with `ls`. Honeytokens fire for all 3 files (6 alerts). | Rule 100100 (level 12) | T1083 File and Directory Discovery |
| 14:39:19 | Reads `passwords_backup.txt` with `cat` | Rule 100100 (level 12) | T1552.001 Credentials In Files |
| 14:39:25 | Reads `aws_credentials.txt` with `cat` | Rule 100100 (level 12) | T1552.001 Credentials In Files |
| 14:39:38 to 14:39:39 | Adds a scheduled task (cron job) for `intern` | Rule 554 "File added" and rule 2832 "Crontab entry changed" (both level 5) | T1053.003 Cron |
| 14:40:21 | Logs in again and adds an SSH backdoor key to `/home/intern/.ssh/authorized_keys` | Rule 554 "File added" (level 5) and rule 40112 (level 12) | T1098.004 SSH Authorized Keys |
| 14:40:39 | Another SSH login as `intern` succeeds | Rule 5715 (level 3 only, no real alert) | T1078 Valid Accounts |
| 14:40:53 | A new SSH session downloads all 3 secret files over SFTP | Rule 100100 (level 12, program: `sftp-server`) | T1048 Exfiltration Over Alternative Protocol |

### Replay: proving the new detection rules

After Round 1, five custom rules were written (100110, 100120, 100121, 100130, 100140). Four of them were proven with a live replay of the key login, persistence and theft steps. Rule 100110 (Nmap web scan) was tested with `wazuh-logtest`.

| Time | What happened | Detected by | MITRE ATT&CK |
|---|---|---|---|
| 15:01:19 | `intern` logs in with the attacker's SSH key | Rule 100130 | T1078 Valid Accounts |
| 15:01:26 | Cron job changed | Rule 100121 | T1053.003 Cron |
| 15:01:35 | SSH key added | Rule 100120 | T1098.004 SSH Authorized Keys |
| 15:01:47 | `aws_credentials.txt` copied off the server | Rule 100140 (level 15) | T1048 Exfiltration Over Alternative Protocol |

### Round 2: the same attack with auto-defense on

| Time | What happened | Detected by | MITRE ATT&CK |
|---|---|---|---|
| 15:17:27 | Password spraying begins again | Attacker's hydra output | T1110.003 Password Spraying |
| 15:17:30 | Brute force alert (non-existent user `admin`) | Rule 5712 | T1110 Brute Force |
| 15:17:32 | Attacker IP blocked by the firewall on bf-web1 | Rule 651 (Active Response) | n/a |
| 15:22:32 | Block expires (5-minute timeout, by design) | Rule 652 | n/a |

Result: hydra was cut off after 11 tries and found 0 valid passwords.

## 4. Impact

- **Confidentiality:** 3 files were copied off the server: `payroll_2026.csv`, `aws_credentials.txt`, `passwords_backup.txt`. All three are fake honeytokens.
- **Integrity:** one account was taken over. A backdoor SSH key and a cron job were added. Both have been removed.
- **Availability:** no impact.

## 5. Indicators of compromise

- **Attacker IP:** 192.168.64.6
- **Usernames tried:** admin, test, hacker, root, intern (only `intern` worked)
- **Compromised account:** intern
- **Persistence locations:** `/var/spool/cron/crontabs/intern`, `/home/intern/.ssh/authorized_keys`
- **Files stolen:** `/srv/bluefeather/finance/payroll_2026.csv`, `/srv/bluefeather/it/aws_credentials.txt`, `/srv/bluefeather/it/passwords_backup.txt`
- **Attacker tools:** nmap, hydra, SSH, SFTP

## 6. Response actions (completed)

1. Removed the attacker's SSH key and scheduled task.
2. Set a strong random password for `intern` (15:24:20, rule 5555 "PAM: User changed password").
3. Restricted SSH: only the admin account may log in (`AllowUsers astha`), root login is off, and each connection gets at most 3 login tries.
4. Restricted `/srv/bluefeather` to the `bf-it` group.
5. Turned on Active Response: the firewall blocks an IP for 5 minutes when brute-force rules 5712, 5763 or 5551 fire.
6. Tuned rule 100121 so it ignores crontab's temporary files (a false positive found during this incident).

## 7. Round 1 vs Round 2

| | Round 1 | Round 2 |
|---|---|---|
| Auto-defense | Off | On |
| `intern` password | Weak | Same weak password |
| Failed logins | 70 (counted in the server's logs) | 11 tries before the block (hydra) |
| Outcome | Password found in 56 seconds | Attacker cut off after 5 seconds, 0 passwords found |
| Data stolen | 3 files | None |

Note: the SIEM shows the `intern` password was not reset until 15:24:20 (rule 5555), after Round 2 ended. So Round 2 faced the same weak password hydra cracked in Round 1. Hydra was cut off after 11 tries, long before reaching it (in Round 1 it took about 70).

## 8. Detection coverage, gaps and next steps

- **Coverage:** Round 1 detected 8 of 10 attack stages. With the custom rules, 9 of 10.
- **Fixed by the custom rules:** in Round 1 the cron job and the backdoor key only produced level 5 events (rules 554 and 2832), hidden among 325 events in 6 minutes. Rules 100121 and 100120 now raise them to level 10 and 12.
- **Gap 1, the port scan:** Wazuh reads logs, and most port-scan traffic never reaches a log file. Next step: add a network sensor such as Suricata.
- **Gap 2, auto-defense only reacts to password guessing:** an attacker who already has a valid password or key is not blocked. Next step: consider Active Response on the exfiltration rule 100140.
- **Gap 3, the block is temporary:** it lasts 5 minutes. Next step: a permanent block list for confirmed attackers.
- **Gap 4, SSH still accepts passwords:** next step: allow SSH keys only (`PasswordAuthentication no`).
- **Gap 5, baseline hardening:** before the attack, bf-web1 scored 47% on the CIS Ubuntu 24.04 benchmark (Wazuh SCA). Next step: work through the failed checks.
- **Real-world step:** if these files held real secrets, disable the AWS access key and change every password in the backup file right away.

## 9. AI analyst review (human in the loop)

The first draft came from the local AI analyst v3. Its verified facts were correct, and it correctly stated that the data was stolen before any auto-defense block. The human review fixed four smaller problems:

1. It recommended removing the cron job and key and resetting the password. All three were already done.
2. It said the brute-force attempts were "detected and stopped" and asked to "confirm the block remains active". Nothing was stopped in Round 1, and the Round 2 block expired after 5 minutes by design.
3. It labeled reading the secret files as "Execution". The correct tactics are Discovery (`ls`) and Credential Access (`cat`).
4. It called the 15:01 events the backdoor install. Those were a planned replay; the real install was at 14:40:21. The Round 1 persistence events (rules 554 and 2832, level 5) were below the tool's level-10 filter, and the team notes did not mention the replay, so this was a context gap and not only an AI error.

The full comparison of AI analyst v1, v2 and v3 is in `ai-analyst/EVALUATION.md`.
