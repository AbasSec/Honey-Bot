import threading
import socket
import paramiko
import os
import uuid
import time
from src.core.logger import HoneyLogger
from src.services.emulator.fake_fs import FakeEnvironment

honey_logger = HoneyLogger(service_name="SSH")

class HoneySSHServer(paramiko.ServerInterface):
    def __init__(self, client_ip, client_port, session_id):
        self.event = threading.Event()
        self.client_ip = client_ip
        self.client_port = client_port
        self.session_id = session_id
        self.username = None
        self.password = None

    def check_channel_request(self, kind, chanid):
        if kind == 'session':
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        self.username = username
        self.password = password
        
        # Add realistic authentication delay
        time.sleep(1.5)
        
        honey_logger.log_interaction(
            session_id=self.session_id,
            source_ip=self.client_ip,
            source_port=self.client_port,
            username=username,
            password=password,
            command="AUTH"
        )
        
        # Accept authentication to allow them to drop into fake shell
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username, key):
        time.sleep(1.0)
        honey_logger.log_interaction(
            session_id=self.session_id,
            source_ip=self.client_ip,
            source_port=self.client_port,
            username=username,
            command="AUTH_PUBKEY",
            payload=f"Key: {key.get_base64()}"
        )
        # Force password authentication instead
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return 'password'

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def check_channel_exec_request(self, channel, command):
        honey_logger.log_interaction(
            session_id=self.session_id,
            source_ip=self.client_ip,
            source_port=self.client_port,
            username=self.username,
            password=self.password,
            command=command.decode('utf-8', errors='replace')
        )
        # We could execute it, but simple exit for exec requests to force shell
        self.event.set()
        return True


def handle_ssh_connection(client, addr):
    client_ip, client_port = addr
    session_id = str(uuid.uuid4())[:8]
    try:
        transport = paramiko.Transport(client)
        transport.add_server_key(host_key)
        
        server = HoneySSHServer(client_ip, client_port, session_id)
        try:
            transport.start_server(server=server)
        except paramiko.SSHException as e:
            print(f"[SSH] SSH negotiation failed: {e}")
            return
            
        channel = transport.accept(20)
        if channel is None:
            return
            
        server.event.wait(10)
        if not server.event.is_set():
            return
            
        # Initialize fake environment
        fake_env = FakeEnvironment(server.username)
            
        # Fake interactive shell
        channel.send("Welcome to Ubuntu 20.04.2 LTS (GNU/Linux 5.4.0-72-generic x86_64)\r\n")
        channel.send("Last login: " + time.strftime("%a %b %d %H:%M:%S %Y") + f" from {client_ip}\r\n")
        
        while True:
            cwd_display = "~" if fake_env.cwd == f"/home/{server.username}" else fake_env.cwd
            channel.send(f"{server.username}@server:{cwd_display}$ ")
            command = ""
            while True:
                char = channel.recv(1)
                if not char:
                    break
                # Echo back
                channel.send(char)
                if char == b'\r':
                    channel.send(b'\n')
                    break
                elif char == b'\x03': # Ctrl+C
                    channel.send(b'^C\r\n')
                    command = ""
                    break
                elif char == b'\x04': # Ctrl+D
                    command = "exit"
                    break
                elif char == b'\x08' or char == b'\x7f': # Backspace
                    if len(command) > 0:
                        command = command[:-1]
                        channel.send(b'\b \b')
                    continue
                command += char.decode('utf-8', errors='replace')
                
            if not char:
                break
                
            command = command.strip()
            if command:
                honey_logger.log_interaction(
                    session_id=session_id,
                    source_ip=client_ip,
                    source_port=client_port,
                    username=server.username,
                    password=server.password,
                    command=command
                )
                
                output = fake_env.execute_command(command)
                if output == "logout\r\n":
                    channel.send(output)
                    break
                if output:
                    channel.send(output)

    except Exception as e:
        print(f"[SSH] Exception handling client {addr}: {e}")
    finally:
        try:
            transport.close()
        except:
            pass

def generate_key_if_not_exists(key_filename):
    if not os.path.exists(key_filename):
        print(f"Generating new RSA key: {key_filename}")
        os.makedirs(os.path.dirname(key_filename), exist_ok=True)
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(key_filename)

host_key_path = os.getenv("SSH_KEY_PATH", "data/ssh_host_rsa_key")

try:
    generate_key_if_not_exists(host_key_path)
    host_key = paramiko.RSAKey(filename=host_key_path)
except Exception as e:
    print(f"Failed to load or generate SSH key: {e}")
    host_key = None

def start_ssh_service(port=22):
    if not host_key:
        print("Cannot start SSH service without host key.")
        return
        
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('0.0.0.0', port))
        sock.listen(100)
        print(f"Starting SSH Honeypot on port {port}...")
        
        while True:
            client, addr = sock.accept()
            threading.Thread(target=handle_ssh_connection, args=(client, addr)).start()
    except Exception as e:
        print(f"[SSH] Server error: {e}")

if __name__ == '__main__':
    start_ssh_service(2222)
