import socket
import threading
import json
import os
import uuid
from datetime import datetime, timezone
import paramiko

HOST = "0.0.0.0"
PORT = 2222
LOG_FILE = "logs/ssh_events.jsonl"
KEY_FILE = "honeypot/host_key"

def log_event(event):
    event["time"] = datetime.now(timezone.utc).isoformat()
    os.makedirs("logs", exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(event) + "\n")
    print("[TRAP]", json.dumps(event), flush=True)

def fake_output(command, username):
    cmd = command.strip()
    low = cmd.lower()
    if low == "whoami":
        return username
    if low == "id":
        return "uid=0(root) gid=0(root) groups=0(root)" if username == "root" else "uid=1000(" + username + ") gid=1000(" + username + ") groups=1000(" + username + ")"
    if low == "hostname":
        return "prod-server-01"
    if low == "pwd":
        return "/root" if username == "root" else "/home/" + username
    if low in ("ls", "ls -la", "ls -l"):
        return "total 24\ndrwxr-xr-x 3 root root 4096 Jan  1 09:12 .\ndrwxr-xr-x 5 root root 4096 Jan  1 09:12 ..\n-rw-r--r-- 1 root root  220 Jan  1 09:12 .bashrc\ndrwxr-xr-x 2 root root 4096 Jan  1 09:12 backups\n-rw------- 1 root root  512 Jan  1 09:12 config.yml"
    if low == "cat /etc/passwd":
        return "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\nmysql:x:111:116:MySQL Server:/nonexistent:/bin/false"
    if low == "uname -a":
        return "Linux prod-server-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux"
    if low in ("ps aux", "ps -ef"):
        return "USER  PID %CPU %MEM COMMAND\nroot    1  0.0  0.1 /sbin/init\nroot  812  0.2  1.4 /usr/sbin/sshd\nmysql 1044 1.1  4.8 /usr/sbin/mysqld\nwww-data 1201 0.3 2.2 nginx: worker process"
    if low in ("ifconfig", "ip a", "ip addr"):
        return "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n        inet 10.0.1.24  netmask 255.255.255.0  broadcast 10.0.1.255"
    if low == "history":
        return "  1  apt update\n  2  systemctl status nginx\n  3  mysqldump production > backups/db.sql"
    if low == "env":
        return "USER=" + username + "\nHOME=/root\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    if low == "crontab -l":
        return "0 2 * * * /usr/local/bin/backup.sh"
    if low.startswith("wget ") or low.startswith("curl "):
        return "Resolving host... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: 48213 (47K)\nSaving to: 'payload'\npayload 100%[===================>] 47K --.-KB/s in 0.1s"
    if low.startswith("chmod "):
        return ""
    if low.startswith("./"):
        return "bash: " + cmd + ": Permission denied"
    if low.startswith("sudo "):
        return fake_output(cmd[5:], username)
    if low.startswith("cat "):
        return "cat: " + cmd[4:] + ": No such file or directory"
    if low.startswith("cd "):
        return ""
    if low == "clear":
        return ""
    return "bash: " + cmd.split()[0] + ": command not found"

class TrapServer(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        self.attempts += 1
        self.username = username
        log_event({"event": "login_attempt", "session": self.session, "ip": self.ip, "username": username, "password_attempt": password, "attempt": self.attempts})
        if self.attempts >= 3:
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_shell_request(self, channel):
        self.shell_event.set()
        return True

    def check_channel_exec_request(self, channel, command):
        cmd = command.decode(errors="ignore")
        log_event({"event": "command", "session": self.session, "ip": self.ip, "username": self.username, "command": cmd, "via": "exec"})
        out = fake_output(cmd, self.username or "root")
        if out:
            channel.send(out.replace("\n", "\r\n") + "\r\n")
        channel.send_exit_status(0)
        channel.close()
        return True

def handle_client(client, addr):
    ip = addr[0]
    session = uuid.uuid4().hex[:8]
    transport = paramiko.Transport(client)
    transport.add_server_key(HOST_KEY)
    server = TrapServer()
    server.ip = ip
    server.session = session
    server.attempts = 0
    server.username = ""
    server.shell_event = threading.Event()
    log_event({"event": "connection", "session": session, "ip": ip})
    try:
        transport.start_server(server=server)
    except Exception:
        transport.close()
        return
    channel = transport.accept(20)
    if channel is None:
        transport.close()
        return
    server.shell_event.wait(10)
    username = server.username or "root"
    prompt = username + "@prod-server-01:~" + ("# " if username == "root" else "$ ")
    log_event({"event": "shell_opened", "session": session, "ip": ip, "username": username})
    channel.send("Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n")
    channel.send(prompt)
    buffer = ""
    try:
        while True:
            data = channel.recv(1024)
            if not data:
                break
            text = data.decode(errors="ignore")
            for ch in text:
                if ch in ("\r", "\n"):
                    channel.send("\r\n")
                    cmd = buffer.strip()
                    buffer = ""
                    if cmd:
                        log_event({"event": "command", "session": session, "ip": ip, "username": username, "command": cmd, "via": "shell"})
                        if cmd.lower() in ("exit", "logout"):
                            channel.send("logout\r\n")
                            raise EOFError
                        out = fake_output(cmd, username)
                        if out:
                            channel.send(out.replace("\n", "\r\n") + "\r\n")
                    channel.send(prompt)
                elif ch in ("\x7f", "\x08"):
                    if buffer:
                        buffer = buffer[:-1]
                        channel.send("\b \b")
                elif ch == "\x03":
                    buffer = ""
                    channel.send("^C\r\n" + prompt)
                elif ch == "\x04":
                    raise EOFError
                else:
                    buffer += ch
                    channel.send(ch)
    except Exception:
        pass
    log_event({"event": "session_closed", "session": session, "ip": ip, "username": username})
    try:
        channel.close()
    except Exception:
        pass
    transport.close()

def load_host_key():
    os.makedirs("honeypot", exist_ok=True)
    if os.path.exists(KEY_FILE):
        return paramiko.RSAKey(filename=KEY_FILE)
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(KEY_FILE)
    return key

HOST_KEY = load_host_key()

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    sock.listen(100)
    print("TrapMind SSH honeypot listening on port", PORT, flush=True)
    print("Local test: ssh root@127.0.0.1 -p 2222  (any password, 3rd try enters)", flush=True)
    while True:
        client, addr = sock.accept()
        thread = threading.Thread(target=handle_client, args=(client, addr), daemon=True)
        thread.start()

main()
