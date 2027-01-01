import subprocess
import sys
import time

print("Starting TrapMind AI Honeypot Server...", flush=True)
print("SSH trap  -> port 2222", flush=True)
print("Web trap  -> port 8080", flush=True)
print("Press Ctrl+C to stop both", flush=True)
print("-" * 50, flush=True)

ssh = subprocess.Popen([sys.executable, "-u", "honeypot/ssh_honeypot.py"])
web = subprocess.Popen([sys.executable, "-u", "honeypot/web_honeypot.py"])

try:
    while True:
        time.sleep(1)
        if ssh.poll() is not None or web.poll() is not None:
            print("One trap stopped, shutting down...", flush=True)
            break
except KeyboardInterrupt:
    print("\nStopping TrapMind...", flush=True)
finally:
    ssh.terminate()
    web.terminate()
    ssh.wait()
    web.wait()
    print("TrapMind stopped.", flush=True)
