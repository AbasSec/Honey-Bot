import threading
import multiprocessing
from src.core.database import init_db
from src.services.ssh_service import start_ssh_service
from src.services.ftp_service import start_ftp_service
from src.services.http_service import start_http_service
from src.dashboard.app import app as dashboard_app

def run_dashboard():
    print("[*] Starting Web Dashboard on port 5000...")
    dashboard_app.run(host='0.0.0.0', port=5000, debug=False, use_reloader=False)

def main():
    print("[*] Initializing Database...")
    init_db()
    print("[*] Database Initialized.")
    
    # Start Dashboard in a separate process
    dashboard_process = multiprocessing.Process(target=run_dashboard)
    dashboard_process.daemon = True
    dashboard_process.start()
    
    # Start threads for each service
    ssh_thread = threading.Thread(target=start_ssh_service, args=(2222,))
    ftp_thread = threading.Thread(target=start_ftp_service, args=(2121,))
    http_thread = threading.Thread(target=start_http_service, args=(8080,))
    
    ssh_thread.daemon = True
    ftp_thread.daemon = True
    http_thread.daemon = True
    
    ssh_thread.start()
    ftp_thread.start()
    http_thread.start()
    
    print("[*] HoneyBot is active. Press Ctrl+C to stop.")
    try:
        while True:
            # Keep main thread alive
            ssh_thread.join(1)
    except KeyboardInterrupt:
        print("\n[*] Shutting down HoneyBot...")
        dashboard_process.terminate()

if __name__ == "__main__":
    main()
