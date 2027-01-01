# TrapMind - AI Honeypot Server

A deception-based honeypot that traps attackers in a fake SSH server and a fake web admin login, records everything they do, and uses a machine learning model to classify attacker intent, risk and MITRE ATT&CK technique.

## What it catches

- SSH brute-force login attempts (username + password tried, attacker IP, session timeline)
- Attacker shell commands inside a fake Ubuntu production server
- Web admin brute-force attempts
- SQL injection, XSS and path traversal payloads
- Probes for `/.env`, `/wp-admin`, `/login` and other sensitive paths

## How it works

1. **SSH honeypot (port 2222)** - speaks the real SSH protocol using Paramiko. Rejects the first two password attempts, then lets the attacker into a fake shell with decoy files and commands.
2. **Web honeypot (port 8080)** - fake server admin login page plus decoy `/.env` file. Every login attempt and probe is logged with attack type detection.
3. **AI brain** - a Naive Bayes machine learning classifier trained on labelled attacker commands. It predicts intent (recon, credential access, malware download, persistence, execution, defense evasion) with confidence, maps it to MITRE ATT&CK, and scores session risk from 0 to 100.
4. **Reports** - incident report per session and an attack summary with top IPs, usernames, passwords, commands and attack types.

## Local test results

Tested locally with a simulated attacker session:

- 37 total events captured across 13 sessions
- 13 SSH login attempts, 2 web login attempts, 3 web probes
- Full attack chain captured: `whoami`, `ls -la`, `cat /etc/passwd`, `wget` payload download, `chmod +x`, `./payload`
- AI verdict for the main session: **Risk 100/100, CRITICAL - attacker tried to install/run malware**
- SQL injection attempt (`admin' OR '1'='1`) detected and labelled

## Run it

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 run.py
- SSH trap: ssh root@127.0.0.1 -p 2222 (any password, 3rd attempt enters the fake shell)
- Web trap: http://127.0.0.1:8080/login

Analyse captured sessions:

    python3 ai_brain/analyze.py
    python3 ai_brain/summary.py

## Project structure

    ai-honeypot-server/
      run.py                  # starts both traps together
      honeypot/
        ssh_honeypot.py       # fake SSH server and shell
        web_honeypot.py       # fake web admin login
      ai_brain/
        analyze.py            # ML intent classifier + incident report
        summary.py            # attack summary statistics
      logs/                   # captured events (gitignored)
      reports/                # generated incident reports

## Safety

- Built and tested locally first with simulated attacks.
- For real internet exposure, deploy only on an isolated cloud VPS in a container, never on a home network or personal machine.
- No real credentials or real data are used. All files, passwords and server details are decoys.
- Captured payloads are never executed. This project observes attackers, it does not hack back.

## Skills demonstrated

Python, Linux, SSH protocol, Paramiko, HTTP server, machine learning (Naive Bayes), MITRE ATT&CK mapping, threat detection, incident reporting, SOC analysis.

## Roadmap

- Docker deployment on an isolated cloud VPS to capture real internet bot attacks
- GeoIP and threat intelligence enrichment for attacker IPs
- Live alerting for critical sessions
- Larger training dataset from captured real-world sessions
