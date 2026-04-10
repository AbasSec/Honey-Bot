import os
import json
import uuid
import hashlib
from datetime import datetime
from src.core.database import insert_log
from src.core.threat_intel import analyze_payload, get_geoip

PAYLOAD_DIR = os.getenv("PAYLOAD_DIR", "payloads/")

class HoneyLogger:
    def __init__(self, service_name):
        self.service_name = service_name
        os.makedirs(PAYLOAD_DIR, exist_ok=True)

    def log_interaction(self, session_id, source_ip, source_port, username=None, password=None, command=None, payload=None, headers=None):
        payload_path = None
        threat_level = "LOW"
        
        geo_info = get_geoip(source_ip)
        country = geo_info.get("country", "Unknown")
        city = geo_info.get("city", "Unknown")
        
        # Analyze and store payload if present
        if payload:
            if isinstance(payload, bytes):
                payload_str = payload.decode('utf-8', errors='replace')
            else:
                payload_str = str(payload)
                
            threat_level = analyze_payload(payload_str, command, headers)
            
            # Save raw payload to disk to avoid bloating the DB
            payload_id = str(uuid.uuid4())
            payload_path = os.path.join(PAYLOAD_DIR, f"{self.service_name}_{payload_id}.raw")
            with open(payload_path, 'wb') as f:
                if isinstance(payload, str):
                    f.write(payload.encode('utf-8'))
                else:
                    f.write(payload)

        headers_json = json.dumps(headers) if headers else None

        insert_log(
            service=self.service_name,
            session_id=session_id,
            source_ip=source_ip,
            source_port=source_port,
            username=username,
            password=password,
            command=command,
            payload_path=payload_path,
            headers=headers_json,
            threat_level=threat_level,
            country=country,
            city=city
        )
        print(f"[{self.service_name}] [{session_id}] [{source_ip}:{source_port}] {country}/{city} Logged interaction. Threat: {threat_level}")
