# BlueFeather AI SOC Analyst: Evaluation of v1, v2 and v3

**What it is:** a Python tool that pulls high-severity alerts from the Wazuh indexer, builds a timeline, and asks a local AI model (Ollama, qwen3.5:4b) to draft an incident report. Nothing leaves the laptop.

**The test:** all three versions wrote a report on the same attack (Operation Peacock, 2026-12-09, 14:30 to 15:25). A human analyst checked every claim against the SIEM.

## Scorecard: serious errors

| # | Check | v1 | v2 | v3 |
|---|---|---|---|---|
| 1 | Does not tell us to block our own admin Mac (192.168.64.1) | ❌ | ✅ | ✅ |
| 2 | Covers only the attack window (no morning test alerts) | ❌ | ✅ | ✅ |
| 3 | Groups repeated alerts correctly (no merging events hours apart) | ❌ | ✅ | ✅ |
| 4 | Correct first login time (14:36:41) | ❌ | ✅ | ✅ |
| 5 | Separates guessed usernames from the account actually taken over | ❌ | ✅ (mostly) | ✅ |
| 6 | Notices that auto-defense blocked the attacker | ❌ | ✅ | ✅ |
| 7 | Leaves out the known false positive (crontab temp file) | ❌ | ❌ | ✅ |
| 8 | Says the data was stolen BEFORE auto-defense acted | n/a | ❌ | ✅ |
| | **Serious errors** | **7** | **2** | **0** |

v2's error #8 was the most dangerous of all: it claimed auto-defense prevented the data theft. The theft happened at 14:40:53; the first block came at 15:17:32. A report like that could lead a company to skip telling anyone that credentials were stolen.

## What changed in each version

| Version | Change | Why |
|---|---|---|
| v1 | Alerts (level 10+) are sent to the AI, which writes the report | First attempt |
| v2 | `--since` and `--until` time window; a team notes file (`lab_context.md`); alerts grouped only within 10 minutes; Active Response alerts (rules 651 and 652) included; "usernames tried" vs "accounts that logged in" computed in code; AI thinking mode off | Fix v1's 7 errors |
| v3 | "Data left the server" and "order of events" proven in code and marked as facts the AI must not contradict; known false positives removed before the AI sees them; actions already taken listed as "already done" | v2 invented that auto-defense prevented the theft |

## Who caused each error

- **My code (2):** #3 (grouping bug) and #6 (the level-10 filter dropped rule 651, which is level 3).
- **Missing context (2):** #1 (the AI did not know 192.168.64.1 is our Mac) and #2 (no way to pick a time window).
- **AI reasoning (4):** #4 (wrong time), #5 (guessed names treated as victims), #7 (ignored a note about the false positive) and #8 (invented cause and effect).

## v3 issues caught in human review (minor)

1. Re-recommended removing the cron job and key and resetting the password. All were already done.
2. Said brute force was "stopped" in Round 1 and asked to "confirm the block remains active". The block expired after 5 minutes by design.
3. Labeled reading files as "Execution" instead of Discovery and Credential Access.
4. Called the 15:01 replay the backdoor install (real install: 14:40:21). Partly a context gap: the team notes never mentioned the replay.

## Lessons learned

1. Small local models write well but are weak at cause and effect.
2. Anything that matters (did data leave? what happened first?) should be computed in code and handed to the AI as a proven fact.
3. A note in the prompt is a suggestion; a filter in code is a rule. v2 ignored the false-positive note, so v3 removes that alert before the AI ever sees it.
4. Half of the errors were not the AI's fault. Check your own pipeline first.
5. An AI draft still needs a human. v3 had zero serious errors, and a human still caught four smaller ones.

## Decision

Stopped at v3. The remaining issues are minor and are exactly what human review is for. The final, human-reviewed report is `reports/incident-report-IR-2026-001.md`.
