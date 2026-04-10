import os
import time

class FakeEnvironment:
    def __init__(self, username):
        self.username = username
        self.cwd = f"/home/{username}"
        self.filesystem = {
            "/": {"type": "dir", "contents": ["bin", "etc", "home", "var", "usr", "tmp", "root"]},
            "/bin": {"type": "dir", "contents": ["bash", "sh", "ls", "cat", "pwd", "cd", "uname", "ps", "netstat", "whoami"]},
            "/etc": {"type": "dir", "contents": ["passwd", "shadow", "hosts", "resolv.conf"]},
            "/etc/passwd": {"type": "file", "content": "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:admin,,,:/home/admin:/bin/bash\ntest:x:1001:1001::/home/test:/bin/sh\n"},
            "/etc/shadow": {"type": "file", "content": "root:$6$xyz$1234567890abcdef:18000:0:99999:7:::\nadmin:$6$abc$0987654321fedcba:18000:0:99999:7:::\n"},
            "/home": {"type": "dir", "contents": [username, "admin", "test"]},
            f"/home/{username}": {"type": "dir", "contents": [".bashrc", ".profile", "passwords.txt", "backup.sql"]},
            f"/home/{username}/.bashrc": {"type": "file", "content": "# ~/.bashrc: executed by bash(1) for non-login shells.\n"},
            f"/home/{username}/.profile": {"type": "file", "content": "# ~/.profile: executed by the command interpreter for login shells.\n"},
            f"/home/{username}/passwords.txt": {"type": "file", "content": "db_pass=SuperSecret123!\napi_key=AKIAIOSFODNN7EXAMPLE\n"},
            f"/home/{username}/backup.sql": {"type": "file", "content": "INSERT INTO users VALUES (1, 'admin', '21232f297a57a5a743894a0e4a801fc3');\n"},
            "/home/admin": {"type": "dir", "contents": []},
            "/home/test": {"type": "dir", "contents": []},
            "/var": {"type": "dir", "contents": ["log", "www"]},
            "/var/log": {"type": "dir", "contents": ["auth.log", "syslog"]},
            "/var/log/auth.log": {"type": "file", "content": "Accepted password for root from 192.168.1.100 port 54321 ssh2\n"},
            "/var/log/syslog": {"type": "file", "content": "kernel: [    0.000000] Linux version 5.4.0-72-generic\n"},
            "/usr": {"type": "dir", "contents": ["bin", "lib", "share"]},
            "/tmp": {"type": "dir", "contents": []},
            "/root": {"type": "dir", "contents": ["flag.txt"]},
            "/root/flag.txt": {"type": "file", "content": "CTF{y0u_ar3_n0t_r00t}\n"}
        }

    def _resolve_path(self, path):
        if not path:
            return self.cwd
        if path.startswith("/"):
            resolved = path
        else:
            resolved = os.path.join(self.cwd, path)
        
        # Simplify path (handle . and ..)
        parts = resolved.split("/")
        final_parts = []
        for part in parts:
            if part == "" or part == ".":
                continue
            if part == "..":
                if final_parts:
                    final_parts.pop()
            else:
                final_parts.append(part)
        
        return "/" + "/".join(final_parts)

    def execute_command(self, cmd_line):
        parts = cmd_line.strip().split()
        if not parts:
            return ""
        
        cmd = parts[0]
        args = parts[1:]

        # Add realistic delay for execution
        time.sleep(0.1)

        if cmd == "pwd":
            return f"{self.cwd}\r\n"
        
        elif cmd == "cd":
            if not args:
                target = f"/home/{self.username}"
            else:
                target = self._resolve_path(args[0])
            
            if target == "/":
                self.cwd = "/"
                return ""
            
            if target in self.filesystem and self.filesystem[target]["type"] == "dir":
                self.cwd = target
                return ""
            else:
                return f"bash: cd: {args[0]}: No such file or directory\r\n"
                
        elif cmd == "ls":
            target = self.cwd
            if args and not args[0].startswith("-"):
                target = self._resolve_path(args[0])
                
            if target == "/":
                return "  ".join(self.filesystem["/"]["contents"]) + "\r\n"
                
            if target in self.filesystem:
                node = self.filesystem[target]
                if node["type"] == "dir":
                    return "  ".join(node["contents"]) + "\r\n"
                else:
                    return f"{target}\r\n"
            else:
                return f"ls: cannot access '{args[0] if args else target}': No such file or directory\r\n"
                
        elif cmd == "cat":
            if not args:
                return ""
            target = self._resolve_path(args[0])
            if target in self.filesystem:
                node = self.filesystem[target]
                if node["type"] == "file":
                    # Add delay per line for realism
                    content = node["content"]
                    time.sleep(0.05)
                    return content.replace("\n", "\r\n")
                else:
                    return f"cat: {args[0]}: Is a directory\r\n"
            else:
                return f"cat: {args[0]}: No such file or directory\r\n"
                
        elif cmd == "whoami":
            return f"{self.username}\r\n"
            
        elif cmd == "uname":
            if "-a" in args:
                return "Linux server 5.4.0-72-generic #80-Ubuntu SMP Mon Apr 12 23:26:53 UTC 2021 x86_64 x86_64 x86_64 GNU/Linux\r\n"
            return "Linux\r\n"
            
        elif cmd == "ps":
            return "  PID TTY          TIME CMD\r\n 1234 pts/0    00:00:00 bash\r\n 5678 pts/0    00:00:00 ps\r\n"
            
        elif cmd == "netstat":
            return "Active Internet connections (w/o servers)\r\nProto Recv-Q Send-Q Local Address           Foreign Address         State\r\ntcp        0      0 10.0.0.5:22             192.168.1.100:54321     ESTABLISHED\r\n"
            
        elif cmd == "id":
            return f"uid=1000({self.username}) gid=1000({self.username}) groups=1000({self.username}),4(adm),24(cdrom),27(sudo)\r\n"
            
        elif cmd == "echo":
            return " ".join(args) + "\r\n"
            
        elif cmd == "sudo":
            # Fake privilege escalation
            time.sleep(1)
            return f"[sudo] password for {self.username}: \r\nSorry, try again.\r\n"
            
        elif cmd == "exit" or cmd == "logout":
            return "logout\r\n"
            
        else:
            return f"bash: {cmd}: command not found\r\n"
