import pandas as pd

alerts = pd.read_csv("alerts.csv", parse_dates=["time"])

print(alerts.head())
print(alerts.dtypes)

#  Files 
INPUT_FILE = "groups.csv"        # made by group.py
OUTPUT_FILE = "scored.csv"       # used by the dashboard
DECISIONS_FILE = "decisions.csv" # made by the dashboard (may not exist yet)

#  Points (change these to tune the ranking) 
severity_points = {"1": 0, "2": 1, "3": 3, "4": 4, "5": 5}
dangerous_alerts = {
    "new_admin_account": 10,
    "large_upload": 10,
    "suspicious_powershell": 5,
    "phishing_link_clicked": 5,
}
many_types_points = 10    # 3 or more different alert types
night_points = 5          # between 10 PM and 6 AM
busy_points = 3           # 5 or more alerts
false_alarm_penalty = 5   # analysts said false alarm 3+ times


# Read the analysts' false alarm clicks 
try:
    decisions = pd.read_csv(DECISIONS_FILE)
    false_alarms = decisions[decisions["verdict"] == "false_alarm"]
    fa_counts = false_alarms["alert_type"].value_counts().to_dict()
except FileNotFoundError:
    fa_counts = {}


#  Score every group 
groups = pd.read_csv(INPUT_FILE)

all_scores = []
all_reasons = []

for index, row in groups.iterrows():
    score = 0
    reasons = []
    types = str(row["alert_type"]).split(";")

    # 1. How severe is the worst alert?
    sev = str(row["severity"])
    points = severity_points.get(sev, 0)
    if points > 0:
        score += points
        reasons.append(f"+{points} severity {sev}")

    # 2. Any dangerous alert types?
    for t in types:
        if t in dangerous_alerts:
            score += dangerous_alerts[t]
            reasons.append(f"+{dangerous_alerts[t]} {t}")

    # 3. Several different steps looks like an attack chain
    if len(set(types)) >= 3:
        score += many_types_points
        reasons.append(f"+{many_types_points} several different attack steps")

    # 4. Did it happen at night?
    hour = pd.to_datetime(row["start_time"]).hour
    if hour >= 22 or hour < 6:
        score += night_points
        reasons.append(f"+{night_points} happened at night")

    # 5. Lots of alerts in one group?
    if row["num_alerts"] >= 5:
        score += busy_points
        reasons.append(f"+{busy_points} lots of alerts")

    # 6. Learn from analysts
    for t in types:
        if fa_counts.get(t, 0) >= 3:
            score -= false_alarm_penalty
            reasons.append(f"-{false_alarm_penalty} analysts often call {t} a false alarm")

    all_scores.append(score)
    all_reasons.append(" | ".join(reasons))


#  Save the results 
groups["score"] = all_scores
groups["reasons"] = all_reasons
groups = groups.sort_values("score", ascending=False)
groups.to_csv(OUTPUT_FILE, index=False)

print(groups[["group_id", "host", "score", "reasons"]].to_string(index=False))