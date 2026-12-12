import pandas as pd

alerts = pd.read_csv("alerts.csv", parse_dates=["time"])

print(alerts.head())
print(alerts.dtypes)