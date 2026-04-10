import logging
import uuid
from flask import Flask, request, make_response
from src.core.logger import HoneyLogger

# Suppress Flask default logging
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

app = Flask(__name__)
honey_logger = HoneyLogger(service_name="HTTP")

FAKE_RESPONSES = {
    '/admin': '<html><body><h1>Admin Control Panel</h1><form method="POST"><input type="text" name="user"><input type="password" name="pass"><input type="submit"></form></body></html>',
    '/login': '<html><body><h2>Login to Continue</h2><form method="POST"><input type="text" name="username"><input type="password" name="password"><input type="submit"></form></body></html>',
    '/': '<html><body><h1>It works!</h1><p>This is the default web page for this server.</p><p>The web server software is running but no content has been added, yet.</p></body></html>',
}

@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS'])
def catch_all(path):
    path = '/' + path
    source_ip = request.remote_addr
    source_port = request.environ.get('REMOTE_PORT', 0)
    session_id = str(uuid.uuid4())[:8] # Short UUID for session
    
    headers = dict(request.headers)
    
    # Try to extract credentials if it's a form submission
    username = request.form.get('user') or request.form.get('username')
    password = request.form.get('pass') or request.form.get('password')
    
    # Get raw payload (body)
    payload = request.get_data()
    
    command = f"{request.method} {request.url}"
    
    honey_logger.log_interaction(
        session_id=session_id,
        source_ip=source_ip,
        source_port=source_port,
        username=username,
        password=password,
        command=command,
        payload=payload,
        headers=headers
    )
    
    response_body = FAKE_RESPONSES.get(path, '<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>')
    status_code = 404 if path not in FAKE_RESPONSES else 200
    
    response = make_response(response_body, status_code)
    response.headers['Server'] = 'nginx/1.18.0 (Ubuntu)'
    response.headers['X-Powered-By'] = 'PHP/7.4.3'
    
    return response

def start_http_service(port=80):
    print(f"Starting HTTP Honeypot on port {port}...")
    app.run(host='0.0.0.0', port=port, debug=False, threaded=True)

if __name__ == '__main__':
    start_http_service(8080)
