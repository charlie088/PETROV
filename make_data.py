import csv
import random
from datetime import datetime, timedelta # for random timestamps 

# List of host machines 
HOST_MACHINES = ["FIN-LAPTOP-01", "FIN-LAPTOP-04", "IT-LAPTOP-02", "HR-LAPTOP-01", "HR-LAPTOP-07"]

# List of users 
Users = ["J.Moore", "H.Wang", "V.Norm", "J.Gilber", "T.Nora"]

# List of 'noisy' alerts like failed logins 
NOISE_ALERTS = ["failed_login", "firewall_block"]

# Severities Types
Severity_Types = ["low", "medium", "high", "severe"] 

alerts = []

start_time = datetime(2026, 12, 12, 8, 0, 0)
for _ in range(1000):
    offset = random.randint(0, 12 * 3600)
    timestamp = (start_time + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ")
    host = random.choice(HOST_MACHINES)
    user = random.choice(Users)
    alert_type = random.choice(NOISE_ALERTS)
    severity = random.choice(Severity_Types)

    alerts.append({
        "time": timestamp, 
        "host": host,
        "user": user,
        "alert_type": alert_type,
        "severity": severity 
    })

print("Total alerts:", len(alerts))
print("Sample alert:", alerts[0])