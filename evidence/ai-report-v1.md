# BlueFeather Technologies: Incident Report (AI-drafted)

_Generated 2026-12-09 15:52 by the BlueFeather AI SOC Analyst using qwen3.5:4b, running locally. A human analyst must review this draft before it is shared._

## Verified facts (computed from the SIEM, not by the AI)
- Time window: last 24 hours
- High-severity alerts (level 10+): 37
- First alert: 2026-12-09 12:15:23
- Last alert: 2026-12-09 15:17:30
- Alerts by level: L15: 1, L12: 16, L10: 20
- Affected hosts: bf-web1
- Source IPs: 192.168.64.1, 192.168.64.6
- Usernames: admin, hacker, intern, root, test
- Files involved: /home/intern/.ssh/authorized_keys, /srv/bluefeather/finance/payroll_2026.csv, /srv/bluefeather/it/aws_credentials.txt, /srv/bluefeather/it/passwords_backup.txt, /var/spool/cron/crontabs/intern, /var/spool/cron/crontabs/tmp.qoLkES

## 1. Executive summary
On December 9, 2026, BlueFeather Technologies detected a high-severity attack targeting host bf-web1 over a three-hour window. The attacker utilized brute-force authentication attempts and credential harvesting from sensitive file paths. Ultimately, the threat actor achieved persistence via cron jobs and exfiltrated AWS credentials and payroll data. Wazuh SIEM generated 37 high-severity alerts during this incident window.

## 2. Attack timeline
| Time | What happened | MITRE technique |
| :--- | :--- | :--- |
| 2026-12-09 12:15:23 - 12:16:27 | Brute force attempts (User missed password >1 time) | T1110 Brute Force |
| 2026-12-09 12:16:09 | Brute force trying to get access to the system. Non existent user. | T1110 Brute Force |
| 2026-12-09 12:42:17 - 14:39:25 | HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/aws_credentials.txt was read using /usr/bin/cat | T1552.001 Credentials In Files |
| 2026-12-09 14:34:53 | Multiple web server 400 error codes from same source ip. | T1595.002 Vulnerability Scanning |
| 2026-12-09 14:35:49 - 14:36:35 | PAM: Multiple failed logins in a small period of time. | T1110 Brute Force |
| 2026-12-09 14:36:15 - 14:40:21 | Multiple authentication failures followed by a success. | T1078 Valid Accounts, T1110 Brute Force |
| 2026-12-09 14:39:15 - 14:39:15 | HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/finance/payroll_2026.csv was read using /usr/bin/ls | T1552.001 Credentials In Files |
| 2026-12-09 14:39:15 - 14:39:15 | HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/passwords_backup.txt was read using /usr/bin/cat | T1552.001 Credentials In Files |
| 2026-12-09 14:40:53 - 14:40:53 | HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/aws_credentials.txt was read using /usr/lib/openssh/sftp-server | T1552.001 Credentials In Files |
| 2026-12-09 15:01:19 - 15:01:47 | SUSPICIOUS LOGIN: intern logged in with an SSH key from 192.168.64.6 (interns use passwords) | T1078 Valid Accounts |
| 2026-12-09 15:01:26 - 15:01:26 | PERSISTENCE: scheduled task created or changed: /var/spool/cron/crontabs/tmp.qoLkES | T1053.003 Cron |
| 2026-12-09 15:01:26 - 15:01:26 | PERSISTENCE: scheduled task created or changed: /var/spool/cron/crontabs/intern | T1053.003 Cron |
| 2026-12-09 15:01:35 - 15:01:35 | PERSISTENCE: SSH key added to /home/intern/.ssh/authorized_keys (possible backdoor) | T1098.004 SSH Authorized Keys |
| 2026-12-09 15:01:47 - 15:01:47 | EXFILTRATION: honeytoken /srv/bluefeather/it/aws_credentials.txt was copied off the server using /usr/lib/openssh/sftp-server | T1048 Exfiltration Over Alternative Protocol |
| 2026-12-09 15:17:30 - 15:17:30 | Brute force trying to get access to the system. Non existent user. | T1110 Brute Force |

## 3. Attacker activity mapped to the kill chain
*   **Recon:** Vulnerability scanning detected (T1595.002).
*   **Initial Access:** Brute force attempts against non-existent users and PAM logins (T1110).
*   **Discovery:** Unauthorized reading of secret files via cat, ls, and sftp-server (T1552.001).
*   **Credential Access:** Files /srv/bluefeather/it/aws_credentials.txt, /srv/bluefeather/it/passwords_backup.txt, and /srv/bluefeather/finance/payroll_2026.csv were accessed.
*   **Persistence:** Scheduled tasks created in /var/spool/cron/crontabs/tmp.qoLkES and /var/spool/cron/crontabs/intern; SSH key added to /home/intern/.ssh/authorized_keys (T1053.003, T1098.004).
*   **Exfiltration:** AWS credentials copied off the server using sftp-server (T1048).

## 4. Indicators of compromise
*   **IP addresses:** 192.168.64.1, 192.168.64.6
*   **Usernames:** admin, hacker, intern, root, test
*   **Files:** /home/intern/.ssh/authorized_keys, /srv/bluefeather/finance/payroll_2026.csv, /srv/bluefeather/it/aws_credentials.txt, /srv/bluefeather/it/passwords_backup.txt, /var/spool/cron/crontabs/intern, /var/spool/cron/crontabs/tmp.qoLkES
*   **Programs:** /usr/bin/cat, /usr/bin/ls, /usr/lib/openssh/sftp-server

## 5. What our defenses did well
The Wazuh SIEM successfully detected high-severity alerts (level 10+) across the attack timeline. Honeytoken mechanisms identified unauthorized file reads of sensitive credentials and triggered Level 12 alerts. The system logged brute-force attempts and suspicious logins effectively, generating alerts for authentication failures and credential access events.

## 6. Gaps and recommended next steps
1. Block source IPs 192.168.64.1 and 192.168.64.6 at the network perimeter immediately.
2. Investigate the exfiltrated file /srv/bluefeather/it/aws_credentials.txt for data loss or compromise.
3. Review and audit cron jobs in /var/spool/cron/crontabs/tmp.qoLkES and /var/spool/cron/crontabs/intern for unauthorized changes.
4. Revoke SSH keys associated with user 'intern' and verify integrity of /home/intern/.ssh/authorized_keys.
5. Reset credentials for users admin, hacker, intern, root, and test if they were compromised during the attack.

## Appendix: raw alert timeline

```
[2026-12-09 12:15:23 to 2026-12-09 12:16:27] x3 | host=bf-web1 | level 10 | rule 2502: syslog: User missed the password more than one time | MITRE: T1110 Brute Force | 
[2026-12-09 12:16:09] x1 | host=bf-web1 | level 10 | rule 5712: sshd: brute force trying to get access to the system. Non existent user. | MITRE: T1110 Brute Force | src_ip=192.168.64.1 user=hacker
[2026-12-09 12:42:17 to 2026-12-09 14:39:25] x2 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/aws_credentials.txt was read using /usr/bin/cat | MITRE: T1552.001 Credentials In Files | program=/usr/bin/cat file=/srv/bluefeather/it/aws_credentials.txt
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
[2026-12-09 14:40:53] x1 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/aws_credentials.txt was read using /usr/lib/openssh/sftp-server | MITRE: T1552.001 Credentials In Files | program=/usr/lib/openssh/sftp-server file=/srv/bluefeather/it/aws_credentials.txt
[2026-12-09 14:40:53] x1 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/it/passwords_backup.txt was read using /usr/lib/openssh/sftp-server | MITRE: T1552.001 Credentials In Files | program=/usr/lib/openssh/sftp-server file=/srv/bluefeather/it/passwords_backup.txt
[2026-12-09 14:40:53] x1 | host=bf-web1 | level 12 | rule 100100: HONEYTOKEN TRIGGERED: secret file /srv/bluefeather/finance/payroll_2026.csv was read using /usr/lib/openssh/sftp-server | MITRE: T1552.001 Credentials In Files | program=/usr/lib/openssh/sftp-server file=/srv/bluefeather/finance/payroll_2026.csv
[2026-12-09 15:01:19 to 2026-12-09 15:01:47] x2 | host=bf-web1 | level 10 | rule 100130: SUSPICIOUS LOGIN: intern logged in with an SSH key from 192.168.64.6 (interns use passwords) | MITRE: T1078 Valid Accounts | src_ip=192.168.64.6 user=intern
[2026-12-09 15:01:26] x1 | host=bf-web1 | level 10 | rule 100121: PERSISTENCE: scheduled task created or changed: /var/spool/cron/crontabs/tmp.qoLkES | MITRE: T1053.003 Cron | file=/var/spool/cron/crontabs/tmp.qoLkES
[2026-12-09 15:01:26] x1 | host=bf-web1 | level 10 | rule 100121: PERSISTENCE: scheduled task created or changed: /var/spool/cron/crontabs/intern | MITRE: T1053.003 Cron | file=/var/spool/cron/crontabs/intern
[2026-12-09 15:01:35] x1 | host=bf-web1 | level 12 | rule 100120: PERSISTENCE: SSH key added to /home/intern/.ssh/authorized_keys (possible backdoor) | MITRE: T1098.004 SSH Authorized Keys | file=/home/intern/.ssh/authorized_keys
[2026-12-09 15:01:47] x1 | host=bf-web1 | level 15 | rule 100140: EXFILTRATION: honeytoken /srv/bluefeather/it/aws_credentials.txt was copied off the server using /usr/lib/openssh/sftp-server | MITRE: T1048 Exfiltration Over Alternative Protocol | program=/usr/lib/openssh/sftp-server file=/srv/bluefeather/it/aws_credentials.txt
[2026-12-09 15:17:30] x1 | host=bf-web1 | level 10 | rule 5712: sshd: brute force trying to get access to the system. Non existent user. | MITRE: T1110 Brute Force | src_ip=192.168.64.6 user=admin
```
