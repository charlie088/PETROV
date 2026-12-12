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


for key, rows in machine_dict.items():
    print(key, [row["alert_id"] for row in rows])

# print(machine_dict)
