# SOC team notes for the AI analyst (trusted context)
- 192.168.64.1 is the SOC admin's own Mac. Its activity is authorized lab testing.
- 192.168.64.6 is the attacker machine (Operation Peacock).
- bf-web1 (192.168.64.4) is BlueFeather's web server. bf-soc1 (192.168.64.3) is the Wazuh SIEM.
- Usernames admin, test and hacker do not exist on bf-web1. root exists but cannot log in over SSH. They were attacker guesses.
- Alerts for /var/spool/cron/crontabs/tmp.* were a false positive from crontab's temporary file. Rule 100121 has since been tuned.
- Round 2 (from 15:17) was a re-test of the same attack with auto-defense enabled.
- Actions already taken after the incident: removed the attacker's SSH key and scheduled tasks, set a strong random password for intern, restricted SSH to the admin only (AllowUsers astha, MaxAuthTries 3), and restricted /srv/bluefeather to the bf-it group.
