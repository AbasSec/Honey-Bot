import sqlite3
import os
from datetime import datetime

DB_PATH = os.getenv("DB_PATH", "data/honeybot.db")

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Create logs table with added geo and behavioral columns
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS interactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            service TEXT NOT NULL,
            session_id TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            source_port INTEGER,
            username TEXT,
            password TEXT,
            command TEXT,
            payload_path TEXT,
            headers TEXT,
            threat_level TEXT DEFAULT 'UNKNOWN',
            country TEXT DEFAULT 'Unknown',
            city TEXT DEFAULT 'Unknown'
        )
    ''')
    
    conn.commit()
    conn.close()

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def insert_log(service, session_id, source_ip, source_port, username=None, password=None, command=None, payload_path=None, headers=None, threat_level='UNKNOWN', country='Unknown', city='Unknown'):
    conn = get_connection()
    cursor = conn.cursor()
    timestamp = datetime.utcnow().isoformat()
    cursor.execute('''
        INSERT INTO interactions (timestamp, service, session_id, source_ip, source_port, username, password, command, payload_path, headers, threat_level, country, city)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (timestamp, service, session_id, source_ip, source_port, username, password, command, payload_path, headers, threat_level, country, city))
    conn.commit()
    conn.close()
