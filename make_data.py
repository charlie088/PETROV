import csv
import random
from datetime import datetime, timedelta

# Map each host to a internal IP and user
host_info = [
    ("FIN-LAPTOP-01", "10.0.1.11", "H.Wang"),
    ("FIN-LAPTOP-02", "10.0.1.12", "M.Patel"),
    ("IT-LAPTOP-02",  "10.0.1.22", "V.Norm"),
    ("HR-LAPTOP-01",  "10.0.1.31", "J.Gilber"),
    ("HR-LAPTOP-07",  "10.0.1.37", "T.Nora"),
]

# Background noise stricture: (alert_type, severity_int, mitre_tactic, dest_ip, details)
noise_types = [
    ("failed_login",        1, "Credential Access", "10.0.0.5",    "1 failed login to email server"),
    ("usb_device_inserted", 1, "Initial Access",    "",            "Unknown USB storage device connected"),
    ("port_scan",           2, "Discovery",         "10.0.1.0/24", "Scanned 254 internal addresses on port 445"),
    ("antivirus_detection", 5, "Execution",         "",            "EICAR test file detected during scheduled AV self-test"),
]

# 4 step chain 
attack_stages = [
    (0,  "phishing_link_clicked", 2, "Initial Access", "198.51.100.23", "Clicked link in email from invoices@paypa1-billing.com"),
    (15, "suspicious_powershell", 3, "Execution",      "198.51.100.23", "PowerShell ran encoded command downloading a script"),
    (27, "new_admin_account",     4, "Persistence",    "",              "Local admin account 'support_tmp' created"),
    (43, "large_upload",          3, "Exfiltration",   "203.0.113.77",  "2.3 GB uploaded to unknown external server"),
]

alerts = []
start_time = datetime(2026, 12, 12, 8, 0, 0)

#Generate 1000 random background noise alerts across 12 hours 
for _ in range(1000):
    offset = random.randint(0, 12 * 3600)
    timestamp = (start_time + timedelta(seconds=offset)).strftime("%Y-%m-%d %H:%M:%S")
    host, src_ip, user = random.choice(host_info)
    alert_type, severity, tactic, dest_ip, details = random.choice(noise_types)

    alerts.append({
        "time": timestamp,
        "host": host,
        "user": user,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "alert_type": alert_type,
        "severity": severity,
        "mitre_tactic": tactic,
        "details": details,
    })

#4 step attack on FIN-LAPTOP-04 (J.Moore)  at 12:00
target_host = "FIN-LAPTOP-04"
target_src_ip = "10.0.1.42"
target_user = "J.Moore"
attack_start = start_time + timedelta(hours=4, minutes=0) # 4 hours

for mins, stage_type, stage_sev, tactic, dest_ip, details in attack_stages:
    timestamp = (attack_start + timedelta(minutes=mins)).strftime("%Y-%m-%d %H:%M:%S")
    alerts.append({
        "time": timestamp,
        "host": target_host,
        "user": target_user,
        "src_ip": target_src_ip,
        "dest_ip": dest_ip,
        "alert_type": stage_type,
        "severity": stage_sev,
        "mitre_tactic": tactic,
        "details": details,
    })

# Sort the alerts by time 
def get_time(alert):
    return alert["time"]

alerts.sort(key=get_time)

#Give each alert an ID in order 
count = 1
for alert in alerts:
    alert["alert_id"] = "A" + str(count).zfill(4)
    count += 1

#save everything to alerts.csv
columns = [
    "alert_id", "time", "host", "user", "src_ip",
    "dest_ip", "alert_type", "severity", "mitre_tactic", "details"
]

with open("alerts.csv", "w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(file, fieldnames=columns)
    writer.writeheader()
    for alert in alerts:
        writer.writerow(alert)

print("Total alerts written:", len(alerts))
print("First row:", alerts[0])

