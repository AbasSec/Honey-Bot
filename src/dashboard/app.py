import sqlite3
import os
import json
import csv
from io import StringIO
from flask import Flask, render_template, jsonify, request, Response
from src.core.threat_intel import analyze_behavior

app = Flask(__name__)
DB_PATH = os.getenv("DB_PATH", "data/honeybot.db")

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/stats')
def api_stats():
    conn = get_db_connection()
    stats = {}
    
    stats['total_attacks'] = conn.execute("SELECT COUNT(*) FROM interactions").fetchone()[0]
    stats['unique_ips'] = conn.execute("SELECT COUNT(DISTINCT source_ip) FROM interactions").fetchone()[0]
    
    stats['services'] = {row['service']: row['count'] for row in conn.execute("SELECT service, COUNT(*) as count FROM interactions GROUP BY service").fetchall()}
    stats['threats'] = {row['threat_level']: row['count'] for row in conn.execute("SELECT threat_level, COUNT(*) as count FROM interactions GROUP BY threat_level").fetchall()}
    
    stats['timeline'] = [dict(row) for row in conn.execute("SELECT substr(timestamp, 1, 13) as timestamp, COUNT(*) as count FROM interactions GROUP BY substr(timestamp, 1, 13) ORDER BY timestamp DESC LIMIT 50").fetchall()][::-1]
    
    stats['top_commands'] = [dict(row) for row in conn.execute("SELECT command, COUNT(*) as count FROM interactions WHERE command IS NOT NULL AND command != '' GROUP BY command ORDER BY count DESC LIMIT 10").fetchall()]
    
    conn.close()
    return jsonify(stats)

@app.route('/api/attacks')
def api_attacks():
    service = request.args.get('service')
    threat = request.args.get('threat')
    limit = int(request.args.get('limit', 50))
    offset = int(request.args.get('offset', 0))
    
    conn = get_db_connection()
    query = "SELECT * FROM interactions"
    params = []
    where_clauses = []
    if service:
        where_clauses.append("service = ?")
        params.append(service.upper())
    if threat:
        where_clauses.append("threat_level = ?")
        params.append(threat.upper())
        
    if where_clauses:
        query += " WHERE " + " AND ".join(where_clauses)
        
    query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
    params.extend([limit, offset])
    
    rows = conn.execute(query, params).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])

@app.route('/api/ips')
def api_ips():
    conn = get_db_connection()
    rows = conn.execute("SELECT source_ip, country, city, COUNT(*) as count, MAX(threat_level) as max_threat, MAX(timestamp) as last_seen FROM interactions GROUP BY source_ip ORDER BY count DESC").fetchall()
    
    result = []
    for row in rows:
        ip_data = dict(row)
        # Dynamically calculate behavioral profile
        interactions = [dict(r) for r in conn.execute("SELECT command FROM interactions WHERE source_ip = ?", (ip_data['source_ip'],)).fetchall()]
        ip_data['behavior'] = analyze_behavior(interactions)
        result.append(ip_data)
        
    conn.close()
    return jsonify(result)

@app.route('/api/sessions')
def api_sessions():
    conn = get_db_connection()
    rows = conn.execute("SELECT session_id, source_ip, service, MIN(timestamp) as start_time, MAX(timestamp) as end_time, COUNT(*) as interaction_count, MAX(threat_level) as max_threat FROM interactions GROUP BY session_id ORDER BY start_time DESC LIMIT 100").fetchall()
    
    result = []
    for row in rows:
        session_data = dict(row)
        interactions = [dict(r) for r in conn.execute("SELECT command FROM interactions WHERE session_id = ?", (session_data['session_id'],)).fetchall()]
        session_data['behavior'] = analyze_behavior(interactions)
        result.append(session_data)
        
    conn.close()
    return jsonify(result)

@app.route('/api/session/<session_id>')
def api_session_detail(session_id):
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM interactions WHERE session_id = ? ORDER BY timestamp ASC", (session_id,)).fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])

@app.route('/api/export/<format_type>')
def export_data(format_type):
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM interactions ORDER BY timestamp DESC").fetchall()
    conn.close()
    
    data = [dict(row) for row in rows]
    
    if format_type == 'json':
        return Response(json.dumps(data, indent=2), mimetype='application/json', headers={"Content-Disposition": "attachment;filename=honeybot_export.json"})
    elif format_type == 'csv':
        si = StringIO()
        if data:
            writer = csv.DictWriter(si, fieldnames=data[0].keys())
            writer.writeheader()
            writer.writerows(data)
        return Response(si.getvalue(), mimetype='text/csv', headers={"Content-Disposition": "attachment;filename=honeybot_export.csv"})
    
    return "Invalid format", 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
