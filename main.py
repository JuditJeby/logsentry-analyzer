import os
import sys
import re
from datetime import datetime
from dotenv import load_dotenv
from supabase import create_client, Client

# Load and validate environment configuration
load_dotenv()
SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")
THRESHOLD = int(os.getenv("BRUTE_FORCE_THRESHOLD", 3))

if not SUPABASE_URL or not SUPABASE_KEY or "your-" in SUPABASE_URL:
    print("❌ Error: Missing or default credentials found in your .env file!")
    sys.exit(1)

# Initialize Supabase client
supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

# Exact log regex patterns matching your specification
FAILED_PATTERN = r"Failed password for (invalid user )?(\w+) from ([\d\.]+) port"
ACCEPTED_PATTERN = r"Accepted password for (\w+) from ([\d\.]+) port"

def parse_log_file(log_file_path):
    print(f"🔍 Scan initiated. Streaming system logs at: {log_file_path}...")
    if not os.path.exists(log_file_path):
        print(f"❌ Error: Log file '{log_file_path}' not found!")
        sys.exit(1)

    ip_tracker = {}
    
    with open(log_file_path, "r") as file:
        for line in file:
            # 1. Check for failed login attempts
            fail_match = re.search(FAILED_PATTERN, line)
            if fail_match:
                username = fail_match.group(2)
                ip_address = fail_match.group(3)
                
                if ip_address not in ip_tracker:
                    ip_tracker[ip_address] = {
                        "failed_attempts": 0, 
                        "usernames_tried": set(), 
                        "has_logged_in": False
                    }
                ip_tracker[ip_address]["failed_attempts"] += 1
                ip_tracker[ip_address]["usernames_tried"].add(username)
                continue
            
            # 2. Check if that same IP address eventually logged in successfully
            success_match = re.search(ACCEPTED_PATTERN, line)
            if success_match:
                ip_address = success_match.group(2)
                if ip_address in ip_tracker:
                    ip_tracker[ip_address]["has_logged_in"] = True

    return ip_tracker

def process_and_push_threats(ip_tracker):
    for ip, data in ip_tracker.items():
        if data["failed_attempts"] >= THRESHOLD:
            # Determine severity and metrics
            is_compromised = data["has_logged_in"]
            severity = "CRITICAL" if is_compromised else "HIGH"
            threat_level = "critical" if is_compromised else "high"
            users_list = list(data["usernames_tried"])

            print(f"🚨 ALERT: Brute-force pattern from {ip}. Attempts: {data['failed_attempts']}. Severity: {severity}")

            # 1. Append-only to security_incidents
            try:
                supabase.table("security_incidents").insert({
                    "ip_address": ip,
                    "failed_attempts": data["failed_attempts"],
                    "usernames_tried": users_list,
                    "severity": severity
                }).execute()
                print(f"   ↳ 📝 Logged instance to security_incidents.")
            except Exception as e:
                print(f"   ↳ ❌ Failed appending incident for {ip}: {str(e)}")

            # 2. Deduplicated Profile Upsert to threat_intel
            try:
                supabase.table("threat_intel").upsert({
                    "ip_address": ip,
                    "total_failed_attempts": data["failed_attempts"],
                    "usernames_tried": users_list,
                    "is_compromised": is_compromised,
                    "threat_level": threat_level,
                    "last_seen": datetime.utcnow().isoformat()
                }, on_conflict="ip_address").execute()
                print(f"   ↳ 🛡️ Threat profile updated in threat_intel (Threat Level: {threat_level}).")
            except Exception as e:
                print(f"   ↳ ❌ Failed updating threat profile for {ip}: {str(e)}")

if __name__ == "__main__":
    target_log = sys.argv[1] if len(sys.argv) > 1 else "mock_auth.log"
    analysis_results = parse_log_file(target_log)
    process_and_push_threats(analysis_results)
    print("🏁 Security log processing complete.") 
