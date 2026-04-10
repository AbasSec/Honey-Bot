# HoneyBot Advanced Usage Guide 📘🕵️

A comprehensive manual for operating the high-interaction HoneyBot platform. This guide covers daily monitoring, adversary profiling, session replay, and data export.

## 1. Initializing the Deception Environment

1. **Spin Up the Containers:**
   ```bash
   docker-compose up -d
   ```
2. **Verify Setup:**
   Confirm ports `2222` (SSH), `2121` (FTP), `8080` (HTTP), and `5000` (Dashboard) are listening. Ensure no host services conflict.
   Monitor live docker logs: `docker-compose logs -f`.

## 2. Navigating the SOC Dashboard

Access the real-time monitoring interface at `http://localhost:5000`.

### The Overview Page
- **Live Feed:** Instantly streams new connections and commands.
- **Top Commands:** Highlights the most frequently exploited or attempted commands across all protocols.
- **Service Engagement:** A pie chart detailing which traps are absorbing the most attacks.

### Active Sessions & Replay (New)
The **Active Sessions** tab groups all interactions by a unique `Session ID`. 
- **Behavior Tags:** Identifies if the session represents a *Brute Forcer*, a *Scanner*, or a *Manual Attacker*.
- **Session Replay:** Click the **"Replay"** button on any session to load the chronological transcript. This shows exactly what the attacker typed, when they typed it, and if any raw payloads were captured to disk.

### Adversary Profiling (New)
The **Adversary Profiling** tab tracks unique IPs over time.
- **Location:** Automatically populated via GeoIP lookups.
- **Profile:** Combines historical session data to label the persistent behavior of the IP.

## 3. Command-Line Investigations

The deterministic CLI tool is ideal for rapid terminal-based analysis.

**Review Latest Attacks:**
```bash
python -m src.cli show-attacks --limit 50
```

**Find Persistent Bad Actors:**
```bash
python -m src.cli list-ips
```

**Filter for RCE or SQLi (Critical Threats):**
```bash
python -m src.cli logs --filter CRITICAL
```

### Forensic Payload Analysis
Check the `./payloads/` directory. Raw bodies from HTTP POST requests, SSH uploaded keys, and large data blobs are saved here to keep the SQLite database lightweight.
```bash
ls payloads/
# Example: HTTP_a1b2c3d4.raw
cat payloads/HTTP_a1b2c3d4.raw
```

## 4. Exporting Data

For integration with Splunk, ElasticSearch, or Jupyter Notebooks:
- **From Dashboard:** Use the "Export JSON" or "Export CSV" buttons in the sidebar.
- **From API:** 
  - `curl -O http://localhost:5000/api/export/json`
  - `curl -O http://localhost:5000/api/export/csv`

## 5. Simulating a High-Interaction Attack

To see the deception engine in action, act like an attacker:

1. **Connect via SSH:**
   ```bash
   ssh admin@localhost -p 2222
   # Accept the key, enter any password. Notice the realistic delay.
   ```
2. **Explore the Fake Filesystem:**
   ```bash
   ls -la
   cd /etc
   cat passwd
   cd ~
   cat passwords.txt
   ```
3. **Attempt Privilege Escalation:**
   ```bash
   sudo su
   # It will prompt for a password, pause, and deny you.
   ```
4. **Review your Session:** Go to the Dashboard -> **Active Sessions** and replay your transcript.
