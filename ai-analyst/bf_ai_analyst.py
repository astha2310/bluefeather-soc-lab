#!/usr/bin/env python3
"""
BlueFeather AI SOC Analyst
--------------------------
Pulls high-severity alerts from the Wazuh indexer and asks a LOCAL AI model
(running in Ollama on this Mac) to draft an incident report in Markdown.

No alert data ever leaves this computer.

Usage:
    python3 bf_ai_analyst.py                       # last 24 hours
    python3 bf_ai_analyst.py 6                     # last 6 hours
    python3 bf_ai_analyst.py --since "2026-12-09 14:30" --until "2026-12-09 15:25"

Optional: put trusted context from the SOC team in lab_context.md (same folder).
The AI reads it, for example to learn which IP addresses are your own admin machines.

Version 2 changes (after a human review of the first AI report):
  - Exact time windows (--since / --until) so old lab tests are not mixed in
  - Auto-defense actions (Active Response, rules 651/652) are always included
  - Repeated alerts are only merged when they happen close together
  - Facts separate "usernames attempted" from "accounts that actually logged in"
  - Trusted SOC context (lab_context.md) so the AI never suggests blocking your own admin

Version 3 changes (after a human review of the v2 report):
  - Guardrail facts: code proves whether data left the server and whether auto-defense
    acted before or after that, so the AI cannot downplay a breach
  - Known false positives (already tuned rules) are removed before the AI sees them
  - "Thinking" is switched off, so reports take about 1 to 2 minutes

Before running:
    1. Ollama is running (llama icon in the menu bar).
    2. An SSH tunnel to the Wazuh indexer is open in another Terminal tab:
       ssh -N -L 9200:127.0.0.1:9200 astha@192.168.64.3
"""

import argparse
import base64
import getpass
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime

# ---------- Settings ----------
INDEXER_URL = "https://127.0.0.1:9200"          # reached through the SSH tunnel
OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
MODEL = os.environ.get("BF_MODEL", "qwen3.5:4b")
MIN_LEVEL = 10                                   # only high-severity alerts
MAX_ALERTS = 500
ACTIVE_RESPONSE_RULES = ["651", "652"]          # Host blocked / unblocked by auto-defense
LOGIN_SUCCESS_RULES = {"40112", "5715", "100130"}
MERGE_GAP_MINUTES = 10                           # only merge repeats closer than this
CONTEXT_FILE = "lab_context.md"
EXFIL_PROGRAMS = re.compile(r"(sftp-server|/scp)$")
# Alerts we already investigated and tuned away: (rule id, file pattern)
KNOWN_FALSE_POSITIVES = [("100121", re.compile(r"/crontabs/tmp\."))]


def fetch_alerts(user, password, time_filter):
    """Ask the Wazuh indexer for high-severity alerts and auto-defense actions in the window."""
    query = {
        "size": MAX_ALERTS,
        "sort": [{"timestamp": {"order": "asc"}}],
        "_source": [
            "timestamp", "agent.name", "rule.id", "rule.level",
            "rule.description", "rule.mitre.id", "rule.mitre.technique",
            "data.srcip", "data.srcuser", "data.dstuser",
            "data.audit.exe", "data.audit.file.name", "syscheck.path",
        ],
        "query": {"bool": {
            "filter": [{"range": {"timestamp": time_filter}}],
            "should": [
                {"range": {"rule.level": {"gte": MIN_LEVEL}}},
                {"terms": {"rule.id": ACTIVE_RESPONSE_RULES}},
            ],
            "minimum_should_match": 1,
        }},
    }
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    request = urllib.request.Request(
        f"{INDEXER_URL}/wazuh-alerts-*/_search",
        data=json.dumps(query).encode(),
        method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Basic {token}"},
    )
    # LAB ONLY: Wazuh uses a self-signed certificate, so we skip verification.
    # In production you would trust the Wazuh root CA instead.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(request, context=context, timeout=30) as response:
        hits = json.load(response)["hits"]["hits"]
    return [hit["_source"] for hit in hits]


def local_time(ts):
    """Convert Wazuh's UTC timestamp into this Mac's local time."""
    try:
        parsed = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z")
        return parsed.astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return str(ts)


def details(alert):
    """Pull out the useful evidence fields from one alert."""
    data = alert.get("data", {}) or {}
    audit = data.get("audit", {}) or {}
    return {
        "src_ip": data.get("srcip", ""),
        "user": data.get("srcuser") or data.get("dstuser") or "",
        "program": audit.get("exe", ""),
        "file": (audit.get("file", {}) or {}).get("name", "")
                or (alert.get("syscheck", {}) or {}).get("path", ""),
    }


def is_known_false_positive(alert):
    rule_id = alert.get("rule", {}).get("id")
    path = details(alert)["file"]
    return any(rule_id == fp_rule and fp_path.search(path or "")
               for fp_rule, fp_path in KNOWN_FALSE_POSITIVES)


def parse_ts(ts):
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z")
    except (ValueError, TypeError):
        return None


def group_alerts(alerts):
    """Collapse repeated alerts, but only when they happen close together in time."""
    groups = []            # list of (key, group) in time order
    open_groups = {}       # key -> index of the latest group for that key
    for alert in alerts:
        rule = alert.get("rule", {})
        info = details(alert)
        key = (rule.get("id"), rule.get("description"), info["src_ip"],
               info["user"], info["program"], info["file"])
        when_dt = parse_ts(alert.get("timestamp"))
        when = local_time(alert.get("timestamp"))
        index = open_groups.get(key)
        if index is not None:
            last_dt = groups[index][1]["_last_dt"]
            if when_dt and last_dt and (when_dt - last_dt).total_seconds() > MERGE_GAP_MINUTES * 60:
                index = None
        if index is None:
            mitre = rule.get("mitre", {}) or {}
            groups.append((key, {
                "first": when, "last": when, "count": 0, "_last_dt": when_dt,
                "agent": alert.get("agent", {}).get("name", ""),
                "level": rule.get("level"),
                "mitre": ", ".join(f"{i} {t}" for i, t in zip(mitre.get("id", []),
                                                              mitre.get("technique", []))),
                **info,
            }))
            index = len(groups) - 1
            open_groups[key] = index
        group = groups[index][1]
        group["count"] += 1
        group["last"] = when
        group["_last_dt"] = when_dt
    return groups


def facts_section(alerts, grouped, window_text, removed=0):
    """Facts are computed by code, not by the AI, so the numbers are always correct."""
    high = [a for a in alerts if (a.get("rule", {}).get("level") or 0) >= MIN_LEVEL]
    levels = Counter(a.get("rule", {}).get("level") for a in high)
    ips = sorted({g["src_ip"] for _, g in grouped if g["src_ip"]})
    attempted = sorted({g["user"] for _, g in grouped if g["user"]})
    logged_in = sorted({g["user"] for (rule_id, *_), g in grouped
                        if rule_id in LOGIN_SUCCESS_RULES and g["user"]})
    files = sorted({g["file"] for _, g in grouped if g["file"]})
    agents = sorted({g["agent"] for _, g in grouped if g["agent"]})
    blocks = [g for (rule_id, *_), g in grouped if rule_id == "651"]
    block_text = "; ".join(f"{g['src_ip'] or 'unknown IP'} blocked on {g['agent']} at {g['first']}"
                           for g in blocks) or "none in this window"
    lines = [
        "## Verified facts (computed from the SIEM, not by the AI)",
        f"- Time window: {window_text}",
        f"- High-severity alerts (level {MIN_LEVEL}+): {len(high)}",
        f"- First event: {local_time(alerts[0].get('timestamp'))}",
        f"- Last event: {local_time(alerts[-1].get('timestamp'))}",
        "- Alerts by level: " + (", ".join(f"L{lvl}: {n}" for lvl, n in sorted(levels.items(), reverse=True)) or "none"),
        f"- Affected hosts: {', '.join(agents) or 'none recorded'}",
        f"- Source IPs seen: {', '.join(ips) or 'none recorded'}",
        f"- Usernames attempted or used: {', '.join(attempted) or 'none recorded'}",
        f"- Accounts that actually logged in: {', '.join(logged_in) or 'none recorded'}",
        f"- Auto-defense (Active Response) blocks: {block_text}",
        f"- Files involved: {', '.join(files) or 'none recorded'}",
        f"- Known false positives removed before analysis: {removed}",
    ]
    exfil = [g for (rule_id, *_), g in grouped
             if rule_id == "100140" or (rule_id == "100100" and EXFIL_PROGRAMS.search(g["program"] or ""))]
    if exfil:
        first_exfil = min(g["first"] for g in exfil)
        stolen = sorted({g["file"] for g in exfil if g["file"]})
        lines.append(f"- DATA LEFT THE SERVER (exfiltration confirmed): YES, first at {first_exfil}. "
                     f"Files: {', '.join(stolen)}")
        if blocks:
            first_block = min(g["first"] for g in blocks)
            if first_block > first_exfil:
                lines.append(f"- ORDER OF EVENTS: data was stolen at {first_exfil}, BEFORE the first "
                             f"auto-defense block at {first_block}. Auto-defense did NOT prevent this theft.")
            else:
                lines.append(f"- ORDER OF EVENTS: auto-defense first blocked at {first_block}, "
                             f"before the first exfiltration at {first_exfil}.")
    else:
        lines.append("- DATA LEFT THE SERVER (exfiltration confirmed): no evidence in this window")
    return "\n".join(lines)


def timeline_text(grouped):
    """One line per alert group, oldest first, for the AI to read."""
    rows = []
    for (rule_id, description, *_), g in grouped:
        extra = " ".join(f"{k}={v}" for k, v in
                         (("src_ip", g["src_ip"]), ("user", g["user"]),
                          ("program", g["program"]), ("file", g["file"])) if v)
        span = g["first"] if g["count"] == 1 else f"{g['first']} to {g['last']}"
        rows.append(f"[{span}] x{g['count']} | host={g['agent']} | level {g['level']} | "
                    f"rule {rule_id}: {description} | MITRE: {g['mitre'] or 'n/a'} | {extra}")
    return "\n".join(rows)


def build_prompt(facts, timeline, context):
    return f"""You are a senior SOC analyst at BlueFeather Technologies, a small software company.
Below are VERIFIED FACTS and a TIMELINE of high-severity Wazuh SIEM alerts, oldest first.
"x8" means the same alert repeated 8 times.

Write a clear incident report in Markdown with exactly these sections:
## 1. Executive summary
(3 to 4 plain-English sentences a manager can understand.)
## 2. Attack timeline
(A table with columns: Time | What happened | MITRE technique.)
## 3. Attacker activity mapped to the kill chain
(Recon, initial access, discovery, credential access, persistence, exfiltration. Say "not observed" if missing.)
## 4. Indicators of compromise
(IP addresses, usernames, files, programs.)
## 5. What our defenses did well
## 6. Gaps and recommended next steps
(Numbered list.)

Rules:
- Use ONLY the facts, timeline and SOC team notes below. Do not invent IPs, users, files or times.
- Copy times exactly as written in the timeline.
- "Usernames attempted" are guesses by the attacker. Only "Accounts that actually logged in" were compromised.
- Rule 651 means our auto-defense blocked an IP. Mention it under what our defenses did well.
- The "DATA LEFT THE SERVER" and "ORDER OF EVENTS" facts are proven. Never contradict them, and
  never claim a defense prevented something that happened before that defense acted.
- Do not recommend actions the SOC team notes say were already taken. List them as "already done".
- Never recommend blocking or investigating anything the SOC team notes call trusted.
- If something is unknown, say "unknown". Be concise.

SOC TEAM NOTES (trusted context):
{context}

VERIFIED FACTS:
{facts}

TIMELINE:
{timeline}
"""


def ask_ai(prompt):
    body = json.dumps({
        "model": MODEL,
        "prompt": prompt,
        "stream": False, "think": False,
        "options": {"temperature": 0.2},
    }).encode()
    request = urllib.request.Request(OLLAMA_URL, data=body,
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=900) as response:
        text = json.load(response).get("response", "")
    # Some models write their private reasoning inside <think> tags. Remove it.
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def to_epoch_ms(text):
    """Turn a local date and time like '2026-12-09 14:30' into milliseconds since 1970."""
    parsed = datetime.strptime(text, "%Y-%m-%d %H:%M").astimezone()
    return int(parsed.timestamp() * 1000)


def main():
    parser = argparse.ArgumentParser(description="BlueFeather AI SOC Analyst")
    parser.add_argument("hours", nargs="?", default="24",
                        help="look back this many hours (default 24)")
    parser.add_argument("--since", help='start, local time, like "2026-12-09 14:30"')
    parser.add_argument("--until", help='end, local time, like "2026-12-09 15:25"')
    args = parser.parse_args()

    try:
        if args.since:
            time_filter = {"gte": to_epoch_ms(args.since), "format": "epoch_millis"}
            window_text = f"{args.since} to {args.until or 'now'} (local time)"
            if args.until:
                time_filter["lte"] = to_epoch_ms(args.until)
        else:
            if not args.hours.isdigit():
                raise ValueError
            time_filter = {"gte": f"now-{args.hours}h"}
            window_text = f"last {args.hours} hours"
    except ValueError:
        sys.exit('Please write times like "2026-12-09 14:30", or hours as a whole number like 6.')

    context = "No extra context provided."
    if os.path.exists(CONTEXT_FILE):
        with open(CONTEXT_FILE, encoding="utf-8") as notes:
            context = notes.read().strip() or context

    print("BlueFeather AI SOC Analyst")
    print(f"Model: {MODEL} (runs locally in Ollama)\n")
    user = input("Wazuh username [admin]: ").strip() or "admin"
    password = getpass.getpass("Wazuh password (hidden): ")

    print(f"\n[1/3] Pulling level {MIN_LEVEL}+ alerts and auto-defense actions ({window_text})...")
    print(f"      SOC context file: {'found' if context != 'No extra context provided.' else 'not found (optional)'}")
    try:
        alerts = fetch_alerts(user, password, time_filter)
    except urllib.error.HTTPError as err:
        if err.code == 401:
            sys.exit("Wazuh rejected the username or password. Please try again.")
        sys.exit(f"The Wazuh indexer returned an error: {err}")
    except (urllib.error.URLError, ConnectionError, TimeoutError) as err:
        sys.exit("Could not reach the Wazuh indexer at 127.0.0.1:9200.\n"
                 "Is the SSH tunnel running in another tab?\n"
                 "  ssh -N -L 9200:127.0.0.1:9200 astha@192.168.64.3\n"
                 f"Details: {err}")

    if not alerts:
        sys.exit("No high-severity alerts in that time window. Try a wider window.")

    before = len(alerts)
    alerts = [a for a in alerts if not is_known_false_positive(a)]
    removed = before - len(alerts)
    grouped = group_alerts(alerts)
    facts = facts_section(alerts, grouped, window_text, removed)
    timeline = timeline_text(grouped)
    print(f"      Found {len(alerts)} alerts, grouped into {len(grouped)} events.")

    print("[2/3] Asking the local AI analyst to write the report (about 1 to 3 minutes)...")
    try:
        report = ask_ai(build_prompt(facts, timeline, context))
    except (urllib.error.URLError, ConnectionError) as err:
        sys.exit(f"Could not reach Ollama. Is the llama icon in your menu bar?\nDetails: {err}")
    except TimeoutError:
        sys.exit("The AI took too long. Try a smaller time window.")

    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    filename = f"incident-report-{stamp}.md"
    with open(filename, "w", encoding="utf-8") as out:
        out.write("# BlueFeather Technologies: Incident Report (AI-drafted)\n\n")
        out.write(f"_Generated {datetime.now():%Y-%m-%d %H:%M} by the BlueFeather AI SOC Analyst "
                  f"using {MODEL} (analyst v3), running locally. A human analyst must review this draft before it is shared._\n\n")
        out.write(facts + "\n\n")
        out.write(report + "\n\n")
        out.write("## Appendix: raw alert timeline\n\n```\n" + timeline + "\n```\n")

    print(f"[3/3] Done! Report saved as: {filename}\n")
    print(report)


if __name__ == "__main__":
    main()
