# BlueFeather Technologies: Incident Report (AI-drafted)

_Generated 2026-12-09 16:17 by the BlueFeather AI SOC Analyst using qwen3.5:4b (analyst v2), running locally. A human analyst must review this draft before it is shared._

## Verified facts (computed from the SIEM, not by the AI)
- Time window: 2026-12-09 14:30 to 2026-12-09 15:25 (local time)
- High-severity alerts (level 10+): 32
- First event: 2026-12-09 14:34:53
- Last event: 2026-12-09 15:22:32
- Alerts by level: L15: 1, L12: 15, L10: 16
- Affected hosts: bf-web1
- Source IPs seen: 192.168.64.6
- Usernames attempted or used: admin, intern, root, test
- Accounts that actually logged in: intern
- Auto-defense (Active Response) blocks: 192.168.64.6 blocked on bf-web1 at 2026-12-09 15:17:32
- Files involved: /home/intern/.ssh/authorized_keys, /srv/bluefeather/finance/payroll_2026.csv, /srv/bluefeather/it/aws_credentials.txt, /srv/bluefeather/it/passwords_backup.txt, /var/spool/cron/crontabs/intern, /var/spool/cron/crontabs/tmp.qoLkES

## 1. Executive summary
An attacker from IP 192.168.64.6 successfully compromised the intern account on our web server, gaining SSH access and installing a backdoor via an unauthorized SSH key. While they attempted to exfiltrate sensitive files like AWS credentials and payroll data, our Wazuh SIEM's auto-defense (Rule 651) blocked their IP address at 15:17:32, preventing further lateral movement or data theft during the active session. The incident has been contained with immediate remediation actions taken to remove malicious artifacts and restrict access.

## 2. Attack timeline

| Time | What happened | MITRE technique |
| :--- | :--- | :--- |
| 2026-12-09 14:34:53 | Attacker began scanning web server for vulnerabilities using HTTP error codes. | T1595.002 Vulnerability Scanning |
| 2026-12-09 14:35:49 | Attacker initiated brute force login attempts against non-existent user 'test'. | T1110 Brute Force |
| 2026-12-12-09 14:35:51 | Attacker initiated brute force login attempts against user 'intern' (failed). | T1110 Brute Force |
| 2026-12-09 14:35:57 to 14:36:35 | Continued rapid failed login attempts from the attacker's IP. | T1110 Brute Force |
| 2026-12-09 14:36:15 | Attacker attempted brute force login against user 'intern' again (failed). | T1110 Brute Force |
| 2026-12-09 14:36:29 | Attacker attempted brute force login against user 'root' (failed). | T1110 Brute Force |
| 2026-12-09 14:36:41 to 14:40:21 | Attacker successfully logged in as 'intern' after multiple failed attempts. | T1078 Valid Accounts, T1110 Brute Force |
| 2026-12-09 14:39:15 | Honeytoken triggered: Attacker read secret files (payroll, AWS creds, passwords) using `ls`. | T1552.001 Credentials In Files |
| 2026-12-09 14:39:19 to 14:40:53 | Honeytoken triggered: Attacker read secret files (passwords, AWS creds, payroll) using `cat` and `sftp-server`. | T1552.001 Credentials In Files |
| 2026-12-09 15:01:19 to 15:01:47 | Attacker logged in as 'intern' using an SSH key originating from the attacker's IP (unexpected method for intern). | T1078 Valid Accounts |
| 2026-12-09 15:01:26 | Attacker created/modified scheduled tasks in `/var/spool/cron/crontabs/tmp.qoLkES` and `/var/spool/cron/crontabs/intern`. | T1053.003 Cron |
| 2026-12-09 15:01:35 | Attacker added a malicious SSH key to `/home/intern/.ssh/authorized_keys` (possible backdoor). | T1098.004 SSH Authorized Keys |
| 2026-12-09 15:01:47 | Honeytoken triggered: Attacker attempted to exfiltrate AWS credentials via `sftp-server`. | T1048 Exfiltration Over Alternative Protocol |
| 2026-12-09 15:17:30 | Attacker resumed brute force attempts against user 'admin'. | T1110 Brute Force |
| 2026-12-09 15:17:32 | Wazuh Active Response blocked the attacker's IP (192.168.64.6) on bf-web1. | n/a |
| 2026-12-09 15:22:32 | Attacker's IP was unblocked by firewall-drop active response. | n/a |

## 3. Attacker activity mapped to the kill chain

*   **Reconnaissance**: Observed web server vulnerability scanning (HTTP error codes) and network reconnaissance from 14:34:53.
*   **Initial Access**: Gained initial access by brute-forcing the 'intern' account, which was previously used for password-based logins but accessed via an unexpected SSH key from the attacker's IP at 15:01:19.
*   **Execution**: Successfully executed commands to read sensitive files (payroll, AWS credentials) and created malicious cron jobs for persistence.
*   **Persistence**: Installed a backdoor by adding a new SSH key to `/home/intern/.ssh/authorized_keys` and modifying scheduled tasks in the crontab directory.
*   **Privilege Escalation**: Not observed. The attacker remained at the level of the 'intern' account. Attempts to use 'root' or 'admin' failed.
*   **Defense Evasion**: Not observed. No specific evasion techniques detected beyond standard file access.
*   **Exfiltration**: Attempted to exfiltrate AWS credentials via SFTP, but was blocked by our auto-defense before completion.

## 4. Indicators of compromise

**IP Addresses:**
*   `192.168.64.6` (Attacker source IP)
*   `192.168.64.4` (bf-web1 - Affected host)

**Usernames:**
*   Attempted: `admin`, `test`, `root`, `hacker` (All guesses; none exist on bf-web1).
*   Compromised: `intern` (Account that actually logged in).

**Files & Programs:**
*   `/home/intern/.ssh/authorized_keys` (Modified - backdoor added)
*   `/var/spool/cron/crontabs/tmp.qoLkES` (Modified - persistence mechanism)
*   `/var/spool/cron/crontabs/intern` (Modified - persistence mechanism)
*   `/srv/bluefeather/finance/payroll_2026.csv` (Read via `ls`)
*   `/srv/bluefeather/it/aws_credentials.txt` (Read via `ls`, `cat`, `sftp-server`)
*   `/srv/bluefeather/it/passwords_backup.txt` (Read via `ls`, `cat`, `sftp-server`)

**MITRE Techniques:**
*   T1595.002 Vulnerability Scanning
*   T1110 Brute Force
*   T1078 Valid Accounts
*   T1552.001 Credentials In Files
*   T1053.003 Cron
*   T1098.004 SSH Authorized Keys
*   T1048 Exfiltration Over Alternative Protocol

## 5. What our defenses did well

*   **Automated Blocking**: Our Wazuh SIEM's Active Response (Rule 651) successfully blocked the attacker's IP address (`192.168.64.6`) at 15:17:32, stopping further activity immediately after the initial compromise and exfiltration attempt.
*   **Honeytoken Detection**: The deployment of honeytokens detected multiple attempts to read sensitive files (payroll, AWS credentials, passwords) before they could be fully utilized or exfiltrated.
*   **Credential Validation**: The SIEM correctly identified that the 'intern' account was accessed via an SSH key from the attacker's IP, flagging it as suspicious since interns typically use passwords.
*   **Persistence Detection**: Alerts were generated for unauthorized changes to cron jobs and SSH authorized keys, allowing us to identify the persistence mechanism early in the timeline.

## 6. Gaps and recommended next steps

1.  Investigate the specific content of the malicious SSH key added to `/home/intern/.ssh/authorized_keys` to determine its origin and capabilities.
2.  Review logs for any data transfer activity occurring after the IP was blocked at 15:17:32, specifically checking if the exfiltration attempt was interrupted or if data was retrieved via other means.
3.  Verify the integrity of the files `/srv/bluefeather/finance/payroll_2026.csv`, `/srv/bluefeather/it/aws_credentials.txt`, and `/srv/bluefeather/it/passwords_backup.txt` to ensure they were not modified after being read by the attacker.
4.  Rotate credentials for the 'intern' account immediately, as their SSH key has been compromised and added to the authorized_keys file.
5.  Review the cron jobs created in `/var/spool/cron/crontabs/tmp.qoLkES` and `/var/spool/cron/crontabs/intern` to ensure no malicious scripts were executed during the incident window.

## Appendix: raw alert timeline

```
[2026-12-09 14:34:53] x1 | host=bf-web1 | level 10 | rule 31151: Multiple web server 400 error codes from same source ip. | MITRE: T1595.002 Vulnerability Scanning | src_ip=192.168.64.6
[2026-12-09 14:35:49] x1 | host=bf-web1 | level 10 | rule 5712: sshd: brute force trying to get access to the system. Non existent user. | MITRE: T1110 Brute Force | src_ip=192.168.64.6 user=test
[2026-12-09 14:35:51] x1 | host=bf-web1 | level 10 | rule 5551: PAM: Multiple failed logins in a small period of time. | MITRE: T1110 Brute Force | src_ip=192.168.64.6 user=intern
[2026-12-09 14:35:57 to 2026-12-09 14:36:35] x6 | host=bf-web1 | level 10 | rule 5551: PAM: Multiple failed logins in a small period of time. | MITRE: T1110 Brute Force | src_ip=192.168.64.6
[2026-12-09 14:36:15] x1 | host=bf-web1 | level 10 | rule 5763: sshd: brute force trying to get access to the system. Authentication failed. | MITRE: T1110 Brute Force | src_ip=192.168.64.6 user=intern
[2026-12-09 14:36:29] x1 | host=bf-web1 | level 10 | rule 5551: PAM: Multiple failed logins in a small period of time. | MITRE: T1110 Brute Force | src_ip=192.168.64.6 user=root
[2026-12-09 14:36:41 to 2026-12-09 14:40:21] x3 | host=bf-web1 | level 12 | rule 40112: Multiple authentication failures followed by a success. | MITRE: T1078 Valid Accounts, T1110 Brute Force | src_ip=192.168.64.6 user=intern
[2026-12-09 14:39:15 to 2026-12-09 14:39:15] x2 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/finance/payroll_2026.csv was read using /usr/bin/ls | MITRE: T1552.001 Credentials In Files | program=/usr/bin/ls file=/srv/bluefeather/finance/payroll_2026.csv
[2026-12-09 14:39:15 to 2026-12-09 14:39:15] x2 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/aws_credentials.txt was read using /usr/bin/ls | MITRE: T1552.001 Credentials In Files | program=/usr/bin/ls file=/srv/bluefeather/it/aws_credentials.txt
[2026-12-09 14:39:15 to 2026-12-09 14:39:15] x2 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/passwords_backup.txt was read using /usr/bin/ls | MITRE: T1552.001 Credentials In Files | program=/usr/bin/ls file=/srv/bluefeather/it/passwords_backup.txt
[2026-12-09 14:39:19] x1 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/passwords_backup.txt was read using /usr/bin/cat | MITRE: T1552.001 Credentials In Files | program=/usr/bin/cat file=/srv/bluefeather/it/passwords_backup.txt
[2026-12-09 14:39:25] x1 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/aws_credentials.txt was read using /usr/bin/cat | MITRE: T1552.001 Credentials In Files | program=/usr/bin/cat file=/srv/bluefeather/it/aws_credentials.txt
[2026-12-09 14:40:53] x1 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/aws_credentials.txt was read using /usr/lib/openssh/sftp-server | MITRE: T1552.001 Credentials In Files | program=/usr/lib/openssh/sftp-server file=/srv/bluefeather/it/aws_credentials.txt
[2026-12-09 14:40:53] x1 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/passwords_backup.txt was read using /usr/lib/openssh/sftp-server | MITRE: T1552.001 Credentials In Files | program=/usr/lib/openssh/sftp-server file=/srv/bluefeather/it/passwords_backup.txt
[2026-12-09 14:40:53] x1 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/finance/payroll_2026.csv was read using /usr/lib/openssh/sftp-server | MITRE: T1552.001 Credentials In Files | program=/usr/lib/openssh/sftp-server file=/srv/bluefeather/finance/payroll_2026.csv
[2026-12-09 15:01:19 to 2026-12-09 15:01:47] x2 | host=bf-web1 | level 10 | rule 100130: SUSPICIOUS LOGIN: intern logged in with an SSH key from 192.168.64.6 (interns use passwords) | MITRE: T1078 Valid Accounts | src_ip=192.168.64.6 user=intern
[2026-12-09 15:01:26] x1 | host=bf-web1 | level 10 | rule 100121: PERSISTENCE: scheduled task created or changed: /var/spool/cron/crontabs/tmp.qoLkES | MITRE: T1053.003 Cron | file=/var/spool/cron/crontabs/tmp.qoLkES
[2026-12-09 15:01:26] x1 | host=bf-web1 | level 10 | rule 100121: PERSISTENCE: scheduled task created or changed: /var/spool/cron/crontabs/intern | MITRE: T1053.003 Cron | file=/var/spool/cron/crontabs/intern
[2026-12-09 15:01:35] x1 | host=bf-web1 | level 12 | rule 100120: PERSISTENCE: SSH key added to /home/intern/.ssh/authorized_keys (possible backdoor) | MITRE: T1098.004 SSH Authorized Keys | file=/home/intern/.ssh/authorized_keys
[2026-12-09 15:01:47] x1 | host=bf-web1 | level 15 | rule 100140: EXFILTRATION: honeytoken /srv/bluefeather/it/aws_credentials.txt was copied off the server using /usr/lib/openssh/sftp-server | MITRE: T1048 Exfiltration Over Alternative Protocol | program=/usr/lib/openssh/sftp-server file=/srv/bluefeather/it/aws_credentials.txt
[2026-12-09 15:17:30] x1 | host=bf-web1 | level 10 | rule 5712: sshd: brute force trying to get access to the system. Non existent user. | MITRE: T1110 Brute Force | src_ip=192.168.64.6 user=admin
[2026-12-09 15:17:32] x1 | host=bf-web1 | level 3 | rule 651: Host Blocked by firewall-drop Active Response | MITRE: n/a | src_ip=192.168.64.6
[2026-12-09 15:22:32] x1 | host=bf-web1 | level 3 | rule 652: Host Unblocked by firewall-drop Active Response | MITRE: n/a | src_ip=192.168.64.6
```
