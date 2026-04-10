import argparse
import sqlite3
import os
from rich.console import Console
from rich.table import Table

console = Console()
DB_PATH = os.getenv("DB_PATH", "data/honeybot.db")

def get_connection():
    return sqlite3.connect(DB_PATH)

def show_attacks(limit=20, service=None):
    conn = get_connection()
    cursor = conn.cursor()
    query = "SELECT timestamp, service, session_id, source_ip, command, threat_level FROM interactions"
    params = []
    if service:
        query += " WHERE service = ?"
        params.append(service.upper())
    query += " ORDER BY timestamp DESC LIMIT ?"
    params.append(limit)
    
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()

    table = Table(title=f"Recent Attacks {'('+service+')' if service else ''}")
    table.add_column("Timestamp", style="cyan")
    table.add_column("Service", style="magenta")
    table.add_column("Session", style="green")
    table.add_column("IP", style="yellow")
    table.add_column("Command", style="white")
    table.add_column("Threat", style="red")

    for row in rows:
        table.add_row(row[0], row[1], row[2], row[3], str(row[4])[:40], row[5])
    
    console.print(table)

def list_ips():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT source_ip, COUNT(*), MAX(timestamp) FROM interactions GROUP BY source_ip ORDER BY COUNT(*) DESC")
    rows = cursor.fetchall()
    conn.close()

    table = Table(title="Attacker IPs")
    table.add_column("IP Address", style="yellow")
    table.add_column("Interactions", style="magenta")
    table.add_column("Last Seen", style="cyan")

    for row in rows:
        table.add_row(row[0], str(row[1]), row[2])
    
    console.print(table)

def suspicious_ips():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT source_ip, COUNT(*), MAX(threat_level) FROM interactions WHERE threat_level IN ('HIGH', 'CRITICAL') GROUP BY source_ip ORDER BY COUNT(*) DESC")
    rows = cursor.fetchall()
    conn.close()

    table = Table(title="Suspicious IPs (High/Critical)")
    table.add_column("IP Address", style="yellow")
    table.add_column("Attack Count", style="magenta")
    table.add_column("Max Threat", style="red")

    for row in rows:
        table.add_row(row[0], str(row[1]), row[2])
    
    console.print(table)

def stats():
    conn = get_connection()
    cursor = conn.cursor()
    
    console.print("[bold blue]HoneyBot Statistics[/bold blue]\n")
    
    # By Service
    cursor.execute("SELECT service, COUNT(*) FROM interactions GROUP BY service")
    srv_rows = cursor.fetchall()
    table_srv = Table(title="By Service")
    table_srv.add_column("Service")
    table_srv.add_column("Count")
    for r in srv_rows: table_srv.add_row(r[0], str(r[1]))
    console.print(table_srv)

    # By Threat
    cursor.execute("SELECT threat_level, COUNT(*) FROM interactions GROUP BY threat_level")
    thr_rows = cursor.fetchall()
    table_thr = Table(title="By Threat Level")
    table_thr.add_column("Level")
    table_thr.add_column("Count")
    for r in thr_rows: table_thr.add_row(r[0], str(r[1]))
    console.print(table_thr)
    
    conn.close()

def logs(filter_type=None):
    conn = get_connection()
    cursor = conn.cursor()
    query = "SELECT * FROM interactions"
    params = []
    if filter_type:
        query += " WHERE service = ? OR threat_level = ?"
        params.extend([filter_type.upper(), filter_type.upper()])
    query += " ORDER BY timestamp DESC LIMIT 50"
    
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()

    for row in rows:
        console.print(f"[{row[1]}] {row[2]} | {row[3]} | {row[4]} | {row[8]} | {row[11]}", style="dim")

def main():
    parser = argparse.ArgumentParser(description="HoneyBot Deterministic CLI")
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    subparsers.add_parser("show-attacks", help="Show recent attacks").add_argument("--limit", type=int, default=20).add_argument("--service", type=str)
    subparsers.add_parser("list-ips", help="List all attacker IPs")
    subparsers.add_parser("suspicious-ips", help="List high-threat IPs")
    subparsers.add_parser("stats", help="Show overall statistics")
    log_parser = subparsers.add_parser("logs", help="View raw logs")
    log_parser.add_argument("--filter", type=str, help="Filter by service or threat level")

    args = parser.parse_args()

    if not os.path.exists(DB_PATH):
        console.print(f"[bold red]Error: Database not found at {DB_PATH}. Is the HoneyBot running?[/bold red]")
        return

    if args.command == "show-attacks":
        show_attacks(args.limit, args.service)
    elif args.command == "list-ips":
        list_ips()
    elif args.command == "suspicious-ips":
        suspicious_ips()
    elif args.command == "stats":
        stats()
    elif args.command == "logs":
        logs(args.filter)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
