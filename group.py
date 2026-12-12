import pandas as pd

# An hour or more with no alerts from a host starts a new entry for that host
GAP = pd.Timedelta(hours=1)

alerts = pd.read_csv("alerts.csv", parse_dates=["time"])
alerts = alerts.sort_values("time")

machine_dict = {}

# host -> key of that host's current entry in machine_dict
current_key = {}
# host -> how many entries that host has so far
entry_count = {}

for index, row in alerts.iterrows():
    host = row["host"]

    if host in current_key:
        key = current_key[host]
        last_time = machine_dict[key][-1]["time"]
        if row["time"] - last_time < GAP:
            machine_dict[key].append(row)
            continue

    # first alert from this host, or an hour or more since its last one
    entry_count[host] = entry_count.get(host, 0) + 1
    key = f"{host}_{entry_count[host]}"
    current_key[host] = key
    machine_dict[key] = [row]


# --- Step 4: one summary row per story ---
summary_rows = []
alert_rows = []
for group_id, (key, rows) in enumerate(machine_dict.items(), start=1):
    story = pd.DataFrame(rows)
    summary_rows.append({
        "group_id": group_id,
        "host": story["host"].iloc[0],
        "start_time": story["time"].min(),
        "end_time": story["time"].max(),
        "duration_min": (story["time"].max() - story["time"].min()).total_seconds() / 60,
        "alert_count": len(story),
        "alert_types": " -> ".join(story["alert_type"]),
        "users": ", ".join(story["user"].unique()),
        "max_severity": story["severity"].max(),
    })
    story["group_id"] = group_id
    alert_rows.append(story)

groups = pd.DataFrame(summary_rows)
alerts_with_groups = pd.concat(alert_rows)

# --- Step 5: save ---
groups.to_csv("groups.csv", index=False)

# --- Step 6: check ---
needle = "phishing_link_clicked -> suspicious_powershell -> new_admin_account -> large_upload"
assert needle in groups["alert_types"].values, "Hidden attack was split up!"