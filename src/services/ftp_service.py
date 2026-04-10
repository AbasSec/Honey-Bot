from pyftpdlib.authorizers import DummyAuthorizer, AuthenticationFailed
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer
import os
import uuid
from src.core.logger import HoneyLogger

honey_logger = HoneyLogger(service_name="FTP")

class HoneyAuthorizer(DummyAuthorizer):
    def validate_authentication(self, username, password, handler):
        # Log the attempt
        source_ip = handler.remote_ip
        source_port = handler.remote_port
        session_id = handler.session_id
        
        honey_logger.log_interaction(
            session_id=session_id,
            source_ip=source_ip,
            source_port=source_port,
            username=username,
            password=password,
            command="USER/PASS",
            payload=f"Login attempt: {username}/{password}"
        )
        
        # We simulate a successful login for some common accounts to keep them engaged
        if username in ['anonymous', 'admin', 'root', 'test']:
            if not self.has_user(username):
                self.add_user(username, password, '.', perm='elr')
            return super().validate_authentication(username, password, handler)
            
        # Deny others but log them
        raise AuthenticationFailed("530 Login incorrect.")

class HoneyFTPHandler(FTPHandler):
    authorizer = HoneyAuthorizer()
    
    def on_connect(self):
        self.session_id = str(uuid.uuid4())[:8]
        super().on_connect()
    
    def ftp_RETR(self, file):
        # Log file download attempt
        honey_logger.log_interaction(
            session_id=self.session_id,
            source_ip=self.remote_ip,
            source_port=self.remote_port,
            username=self.username,
            command=f"RETR {file}",
            payload=f"File download attempt: {file}"
        )
        super().ftp_RETR(file)
        
    def ftp_STOR(self, file):
        # Log file upload attempt
        honey_logger.log_interaction(
            session_id=self.session_id,
            source_ip=self.remote_ip,
            source_port=self.remote_port,
            username=self.username,
            command=f"STOR {file}",
            payload=f"File upload attempt: {file}"
        )
        # We could intercept the file, but for simplicity we rely on the normal flow which might fail depending on permissions
        super().ftp_STOR(file)

def start_ftp_service(port=21):
    authorizer = HoneyAuthorizer()
    # Add anonymous user pointing to an empty/dummy directory
    os.makedirs('data/ftp_root', exist_ok=True)
    authorizer.add_anonymous('data/ftp_root', perm='elr')
    
    handler = HoneyFTPHandler
    handler.authorizer = authorizer
    handler.banner = "220 (vsFTPd 3.0.3)"
    
    server = FTPServer(("0.0.0.0", port), handler)
    print(f"Starting FTP Honeypot on port {port}...")
    server.serve_forever()

if __name__ == '__main__':
    start_ftp_service(2121)
