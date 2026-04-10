import re
import os
import requests
import json

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", None)
GEOIP_CACHE = {}

COMMON_ATTACK_PATTERNS = {
    "SQL_INJECTION": r"(?i)(union\s+select|select\s+.*?\s+from|drop\s+table|insert\s+into|--\s*$|' OR '1'='1)",
    "XSS": r"(?i)(<script.*?>.*?</script>|javascript:|onerror=|onload=)",
    "RCE_COMMAND_INJECTION": r"(?i)(;.*(wget|curl|nc|bash|sh|ping|whoami)|\|.*(wget|curl|nc|bash|sh|ping|whoami))",
    "PATH_TRAVERSAL": r"(?i)(\.\./\.\./|/etc/passwd|/bin/sh|C:\\Windows\\System32)"
}

def analyze_payload(payload_str, command=None, headers=None):
    """
    Analyzes the interaction to determine the threat level.
    Returns 'LOW', 'MEDIUM', 'HIGH', or 'CRITICAL'.
    """
    threat_level = "LOW"
    combined_content = ""
    if payload_str:
        combined_content += payload_str + " "
    if command:
        combined_content += command + " "
    if headers and isinstance(headers, dict):
        combined_content += " ".join(str(v) for v in headers.values())

    if not combined_content.strip():
        return threat_level

    matched_threats = []
    for attack_type, pattern in COMMON_ATTACK_PATTERNS.items():
        if re.search(pattern, combined_content):
            matched_threats.append(attack_type)

    if matched_threats:
        if "RCE_COMMAND_INJECTION" in matched_threats or "SQL_INJECTION" in matched_threats:
            threat_level = "CRITICAL"
        elif "PATH_TRAVERSAL" in matched_threats or "XSS" in matched_threats:
            threat_level = "HIGH"
        else:
            threat_level = "MEDIUM"

    return threat_level

def get_geoip(ip_address):
    """
    Fetch GeoIP info for IP address. Caches results to avoid rate limiting.
    """
    if ip_address in GEOIP_CACHE:
        return GEOIP_CACHE[ip_address]
        
    # Exclude local IPs
    if ip_address.startswith("127.") or ip_address.startswith("192.168.") or ip_address.startswith("10.") or ip_address.startswith("172."):
        res = {"country": "Local", "city": "Local"}
        GEOIP_CACHE[ip_address] = res
        return res

    try:
        url = f"http://ip-api.com/json/{ip_address}"
        resp = requests.get(url, timeout=3)
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                res = {
                    "country": data.get("country", "Unknown"),
                    "city": data.get("city", "Unknown")
                }
                GEOIP_CACHE[ip_address] = res
                return res
    except Exception:
        pass

    res = {"country": "Unknown", "city": "Unknown"}
    GEOIP_CACHE[ip_address] = res
    return res

def check_ip_reputation(ip_address):
    if not ABUSEIPDB_API_KEY:
        return None
    url = 'https://api.abuseipdb.com/api/v2/check'
    querystring = {'ipAddress': ip_address, 'maxAgeInDays': '90'}
    headers = {'Accept': 'application/json', 'Key': ABUSEIPDB_API_KEY}
    try:
        response = requests.request(method='GET', url=url, headers=headers, params=querystring, timeout=5)
        if response.status_code == 200:
            data = response.json()
            return data.get('data', {})
    except Exception:
        pass
    return None

def analyze_behavior(interactions):
    """
    Analyzes a list of interactions for a session or IP to classify behavior.
    Returns: 'Scanner', 'Brute Forcer', or 'Manual Attacker'
    """
    if not interactions:
        return "Unknown"

    total_commands = len(interactions)
    unique_commands = set()
    auth_attempts = 0
    
    for interaction in interactions:
        cmd = interaction.get('command', '')
        if cmd:
            unique_commands.add(cmd)
            if 'AUTH' in cmd.upper() or 'USER/PASS' in cmd.upper() or 'login' in cmd.lower():
                auth_attempts += 1
                
    if auth_attempts > 3 and total_commands == auth_attempts:
        return "Brute Forcer"
    
    if len(unique_commands) > 3 and total_commands > 3:
        return "Manual Attacker"
        
    return "Scanner"
