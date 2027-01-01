import json
import os
from collections import Counter

FILES = ["logs/ssh_events.jsonl", "logs/web_events.jsonl"]

def load_all():
    events = []
    for path in FILES:
        if os.path.exists(path):
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if line:
                        events.append(json.loads(line))
    return events

def top(counter, n=5):
    if not counter:
        return "none yet"
    return ", ".join(name + " (" + str(count) + ")" for name, count in counter.most_common(n))

def main():
    events = load_all()
    ips = Counter(e.get("ip", "?") for e in events)
    usernames = Counter(e.get("username") for e in events if e.get("username"))
    passwords = Counter(e.get("password_attempt") for e in events if e.get("password_attempt"))
    commands = Counter(e.get("command") for e in events if e.get("command"))
    attacks = Counter(e.get("attack_type") for e in events if e.get("attack_type"))
    paths = Counter(e.get("path") for e in events if e.get("path"))
    sessions = set(e.get("session") for e in events if e.get("session"))
    ssh_logins = sum(1 for e in events if e.get("event") == "login_attempt")
    web_logins = sum(1 for e in events if e.get("event") == "web_login_attempt")
    web_probes = sum(1 for e in events if e.get("event") == "web_probe")

    lines = []
    lines.append("# TrapMind Honeypot - Attack Summary")
    lines.append("")
    lines.append("- Total events captured: " + str(len(events)))
    lines.append("- Sessions: " + str(len(sessions)))
    lines.append("- SSH login attempts: " + str(ssh_logins))
    lines.append("- Web login attempts: " + str(web_logins))
    lines.append("- Web probes: " + str(web_probes))
    lines.append("- Commands captured: " + str(sum(commands.values())))
    lines.append("- Top attacker IPs: " + top(ips))
    lines.append("- Top usernames tried: " + top(usernames))
    lines.append("- Top passwords tried: " + top(passwords))
    lines.append("- Top commands: " + top(commands))
    lines.append("- Web attack types: " + top(attacks))
    lines.append("- Top web paths probed: " + top(paths))
    lines.append("")

    os.makedirs("reports", exist_ok=True)
    with open("reports/summary.md", "w") as f:
        f.write("\n".join(lines))

    print("TrapMind Attack Summary")
    print("-" * 50)
    for line in lines[2:]:
        print(line.replace("- ", ""))
    print("-" * 50)
    print("Saved: reports/summary.md")

main()
