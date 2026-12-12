import argparse
import csv
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

TOTAL_ALERTS = 1000
DAY_START = datetime(2026, 12, 12, 7, 0, 0)
BUSY_MACHINES = 38          # how many machines have a burst of normal activity

# ---------------------------------------------------------------- the company
DEPARTMENTS = ["FIN", "HR", "IT", "SALES", "ENG"]
LAPTOPS = [f"{d}-LAPTOP-{n:02d}" for d in DEPARTMENTS for n in range(1, 17)]
SERVERS = ["SRV-MAIL-01", "SRV-FILES-01", "SRV-WEB-01", "SRV-DB-01", "SRV-HR-01", "SRV-DC-01"]
FIRST = ["H", "M", "V", "J", "T", "A", "B", "C", "D", "E", "K", "L", "N", "P", "R", "S"]
SURNAMES = ["Wang", "Patel", "Norm", "Gilber", "Nora", "Moore", "Khan", "Osei", "Wright", "Novak",
            "Chen", "Murphy", "Ivanova", "Jones", "Smith", "Berg", "Lee", "Adeyemi", "Walsh", "Santos"]

# ------------------------------------------------------------- normal noise
# alert_type: (severity, mitre_tactic, how common, details)
NOISE = {
    "failed_login":           (1, "Credential Access",   30, "1 failed login to {svc}"),
    "usb_device_inserted":    (1, "Initial Access",       6, "USB storage device connected"),
    "software_installed":     (1, "Execution",           10, "Approved package '{pkg}' installed by software centre"),
    "blocked_website":        (2, "Initial Access",      18, "Web proxy blocked category '{cat}'"),
    "unusual_dns_query":      (2, "Command and Control", 14, "Lookup for newly registered domain {dom}"),
    "vpn_login_new_location": (2, "Initial Access",       6, "VPN login from {city}"),
    "port_scan":              (2, "Discovery",            4, "Scanned {n} internal addresses on port {port}"),
    "suspicious_powershell":  (3, "Execution",            4, "PowerShell script flagged by heuristic: {script}"),
}
# Popular outside addresses that lots of machines talk to every day
COMMON_OUTSIDE = ["203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13"]

# ---------------------------------------------------------- attack library
# Stage: list of (alert_type, details, where it connects: "outside", "next_machine" or "")
TECHNIQUES = {
    "Initial Access": [
        ("phishing_link_clicked", "Clicked link in email from {sender}", "outside"),
        ("malicious_attachment_opened", "Opened attachment '{doc}' from an external sender", "outside"),
        ("vpn_login_impossible_travel", "VPN login from {far} 40 minutes after a UK login", "outside"),
        ("rdp_bruteforce_success", "Successful RDP login after 212 failed attempts", "outside"),
    ],
    "Execution": [
        ("office_spawned_shell", "Word spawned cmd.exe", ""),
        ("unsigned_binary_executed", "Unsigned program '{bin}' run from Downloads", ""),
        ("encoded_powershell", "PowerShell ran an encoded command that downloads a script", "outside"),
    ],
    "Persistence": [
        ("new_admin_account", "Local admin account '{acct}' created", ""),
        ("run_key_added", "Registry Run key added for '{bin}'", ""),
        ("new_service_installed", "New service '{svc2}' set to start automatically", ""),
    ],
    "Privilege Escalation": [
        ("uac_bypass", "UAC bypass technique detected", ""),
        ("token_impersonation", "Process impersonated the SYSTEM token", ""),
    ],
    "Credential Access": [
        ("lsass_memory_read", "A process read LSASS memory", ""),
        ("kerberoast_burst", "Unusual burst of Kerberos service ticket requests", ""),
    ],
    "Discovery": [
        ("ad_enumeration", "Directory queried for every admin group member", ""),
        ("share_enumeration", "Enumerated file shares on 46 servers", ""),
    ],
    "Lateral Movement": [
        ("admin_share_login", "Login to the admin share on {next_host}", "next_machine"),
        ("remote_service_exec", "Remote service created on {next_host}", "next_machine"),
        ("internal_rdp_login", "RDP session opened to {next_host}", "next_machine"),
    ],
    "Command and Control": [
        ("beaconing_detected", "Connections every 60 seconds to one outside address", "outside"),
        ("dns_tunnelling", "Long encoded DNS queries to {dom2}", "outside"),
    ],
    "Exfiltration": [
        ("large_upload", "{gb} GB uploaded to an unknown external server", "outside"),
        ("cloud_sync_unusual", "Personal cloud storage synced {gb} GB", "outside"),
        ("encrypted_archive_created", "Password-protected archive of {files} files created", ""),
    ],
    "Impact": [
        ("shadow_copies_deleted", "Volume shadow copies deleted", ""),
        ("mass_file_encryption", "{files} files renamed with a .locked extension", ""),
    ],
}
# "Living off the land": attack steps disguised as everyday alerts
DISGUISES = {
    "Initial Access": ("vpn_login_new_location", "VPN login from {city}", "outside"),
    "Execution": ("suspicious_powershell", "PowerShell script flagged by heuristic: {script}", ""),
    "Discovery": ("port_scan", "Scanned {n} internal addresses on port {port}", ""),
    "Command and Control": ("unusual_dns_query", "Lookup for newly registered domain {dom}", "outside"),
    "Credential Access": ("failed_login", "1 failed login to {svc}", ""),
}
MIDDLE_STAGES = ["Execution", "Persistence", "Privilege Escalation", "Credential Access",
                 "Discovery", "Lateral Movement", "Command and Control"]
STAGE_ORDER = ["Initial Access"] + MIDDLE_STAGES + ["Exfiltration", "Impact"]

# Loud (severity 5) jobs that are expected and harmless
LOUD_BUT_HARMLESS = [
    ("SRV-BACKUP-01", "antivirus_detection", "Execution", "EICAR test file detected during scheduled AV self-test"),
    ("SRV-SCANNER-01", "vuln_scan_activity", "Discovery", "Authorised weekly vulnerability scan touched 2,400 ports"),
    ("SRV-BACKUP-02", "mass_file_read", "Collection", "Nightly backup job read 80,000 files (scheduled)"),
]

LEVELS = {
    #             attacks  decoys  decoy chains  minutes between steps  chance a step is disguised  severity
    "standard":  {"attacks": (1, 1), "decoys": 4,  "chains": 0, "gap": (3, 40),  "disguise": 0.0,  "sev": (2, 4)},
    "stealthy":  {"attacks": (1, 2), "decoys": 8,  "chains": 1, "gap": (10, 85), "disguise": 0.35, "sev": (1, 3)},
    "nightmare": {"attacks": (2, 3), "decoys": 14, "chains": 3, "gap": (10, 85), "disguise": 0.5,  "sev": (1, 3)},
}

FILLERS = {
    "svc": ["email server", "file share", "HR portal", "VPN gateway"], "pkg": ["7zip", "zoom", "python3", "vlc"],
    "cat": ["gambling", "streaming", "social media", "file sharing"],
    "dom": ["cdn-upd8.net", "free-fonts.xyz", "promo-deals.click", "weather-now.app"],
    "city": ["Leeds", "Dublin", "Amsterdam", "Lisbon"], "n": ["12", "30", "64"], "port": ["22", "80", "443"],
    "script": ["printer_setup.ps1", "map_drives.ps1", "teams_cache_clear.ps1"],
    "sender": ["invoices@paypa1-billing.com", "hr-update@0ffice-portal.net", "courier@dhl-parcels.info"],
    "doc": ["Invoice_7731.docm", "Salary_review.xlsm", "Delivery_note.pdf.exe"], "far": ["Lagos", "Sao Paulo", "Hanoi", "Minsk"],
    "bin": ["svch0st.exe", "update_helper.exe", "winlogin32.exe"], "acct": ["support_tmp", "it_helpdesk2", "backup_adm"],
    "svc2": ["WinTelemetrySvc", "PrinterAgentX"], "dom2": ["a9f3k2.cdn-sync.top", "x7q.update-check.click"],
    "gb": ["1.4", "2.3", "3.8", "6.1"], "files": ["4,200", "18,000", "61,500"],
}


class DayBuilder:
    def __init__(self, seed, level):
        self.rng = random.Random(seed)
        self.cfg = LEVELS[level]
        self.alerts = []
        self.ips = {}
        laptops = LAPTOPS[:]
        servers = SERVERS[:]
        self.rng.shuffle(laptops)
        self.rng.shuffle(servers)
        self.free_laptops, self.free_servers = laptops, servers
        self.people = [f"{f}.{s}" for f in FIRST for s in SURNAMES]
        self.rng.shuffle(self.people)

    # ---------- helpers
    def ip(self, host):
        if host not in self.ips:
            self.ips[host] = f"10.0.{2 if host.startswith('SRV') else 1}.{len(self.ips) + 11}"
        return self.ips[host]

    def fill(self, text, **extra):
        for key, options in FILLERS.items():
            text = text.replace("{" + key + "}", self.rng.choice(options))
        for key, value in extra.items():
            text = text.replace("{" + key + "}", value)
        return text

    def add(self, when, host, user, alert_type, severity, tactic, details, dest_ip=""):
        alert = {"when": when, "host": host, "user": user, "src_ip": self.ip(host), "dest_ip": dest_ip,
                 "alert_type": alert_type, "severity": severity, "mitre_tactic": tactic, "details": details}
        self.alerts.append(alert)
        return alert

    def random_time(self, earliest_min, latest_min):
        return DAY_START + timedelta(minutes=self.rng.randint(earliest_min, latest_min))

    # ---------- the needles
    def add_attack(self):
        rng, cfg = self.rng, self.cfg
        first_host, second_host = self.free_laptops.pop(), self.free_servers.pop()
        victim = self.people.pop()
        outside = f"198.51.100.{rng.randint(20, 240)}"

        # Always start by getting in, pick some middle steps, finish by stealing or damaging
        stages = ["Initial Access"] + [s for s in MIDDLE_STAGES if rng.random() < 0.45]
        while len(stages) < 3:
            extra = rng.choice(MIDDLE_STAGES)
            if extra not in stages:
                stages.append(extra)
        stages.sort(key=STAGE_ORDER.index)
        stages.append(rng.choice(["Exfiltration", "Impact"]))

        when = self.random_time(20, 10 * 60)
        host, user, steps = first_host, victim, []
        for stage in stages:
            disguised = stage in DISGUISES and rng.random() < cfg["disguise"]
            alert_type, details, connects = DISGUISES[stage] if disguised else rng.choice(TECHNIQUES[stage])
            dest = outside if connects == "outside" else self.ip(second_host) if connects == "next_machine" else ""
            severity = NOISE[alert_type][0] if disguised else rng.randint(*cfg["sev"])
            alert = self.add(when, host, user, alert_type, severity, stage,
                             self.fill(details, next_host=second_host), dest)
            steps.append((alert, disguised))
            if stage == "Lateral Movement":            # the attacker now works on the second machine
                host = second_host
                if rng.random() < 0.5:
                    user = rng.choice(["svc_admin", "it_helpdesk2"])
            if alert_type == "new_admin_account" and rng.random() < 0.6:
                user = alert["details"].split("'")[1]   # the attacker switches to the account they made
            when += timedelta(minutes=rng.randint(*cfg["gap"]))
        return {"stages": stages, "steps": steps}

    # ---------- the haystack
    def add_noise(self):
        rng, cfg = self.rng, self.cfg
        pool = self.free_laptops + self.free_servers
        rng.shuffle(pool)
        machines = []
        for host in pool[:BUSY_MACHINES]:
            owner = "svc_" + host.split("-")[1].lower() if host.startswith("SRV") else self.people.pop()
            machines.append({"host": host, "user": owner, "busy": rng.uniform(0.2, 3.0),
                             "start": self.random_time(0, 14 * 60), "minutes": rng.randint(10, 55)})

        def moment(m):
            return m["start"] + timedelta(seconds=rng.randint(0, m["minutes"] * 60))

        # Decoys: lone odd alerts that are really nothing
        decoy_stages = [s for s in TECHNIQUES if s != "Lateral Movement"]
        for _ in range(cfg["decoys"]):
            m = rng.choice(machines)
            stage = rng.choice(decoy_stages)
            alert_type, details, _ = rng.choice(TECHNIQUES[stage])
            self.add(moment(m), m["host"], m["user"], alert_type, rng.randint(2, 4), stage, self.fill(details))
        # Decoy chains: two harmless odd alerts in attack order, to tempt the detector
        for _ in range(cfg["chains"]):
            m = rng.choice(machines)
            pair = sorted(rng.sample(decoy_stages, 2), key=STAGE_ORDER.index)
            when = moment(m)
            for stage in pair:
                alert_type, details, _ = rng.choice(TECHNIQUES[stage])
                self.add(when, m["host"], m["user"], alert_type, rng.randint(2, 3), stage, self.fill(details))
                when += timedelta(minutes=rng.randint(5, 20))

        # Everyday alerts until the day reaches 1,000
        types = list(NOISE)
        weights = [NOISE[t][2] for t in types]
        while len(self.alerts) < TOTAL_ALERTS:
            m = rng.choices(machines, weights=[x["busy"] for x in machines])[0]
            alert_type = rng.choices(types, weights=weights)[0]
            severity, tactic, _, details = NOISE[alert_type]
            dest = rng.choice(COMMON_OUTSIDE) if alert_type in ("unusual_dns_query", "vpn_login_new_location") else "10.0.0.5"
            self.add(moment(m), m["host"], m["user"], alert_type, severity, tactic, self.fill(details), dest)

    def build(self):
        attacks = [self.add_attack() for _ in range(self.rng.randint(*self.cfg["attacks"]))]
        host, alert_type, tactic, details = self.rng.choice(LOUD_BUT_HARMLESS)
        self.add(self.random_time(30, 13 * 60), host, "svc_" + host.split("-")[1].lower(),
                 alert_type, 5, tactic, details)
        self.add_noise()

        self.alerts.sort(key=lambda a: a["when"])
        for number, alert in enumerate(self.alerts, start=1):
            alert["alert_id"] = f"A{number:04d}"
            alert["time"] = alert.pop("when").strftime("%Y-%m-%d %H:%M:%S")

        answer_key = {
            "attacks": [{
                "stages": a["stages"],
                "hosts": sorted({alert["host"] for alert, _ in a["steps"]}),
                "alert_ids": [alert["alert_id"] for alert, _ in a["steps"]],
                "disguised_steps": [alert["alert_id"] for alert, disguised in a["steps"] if disguised],
            } for a in attacks],
            "loud_but_harmless": {"host": host, "details": details},
        }
        return self.alerts, answer_key


HERE = Path(__file__).parent
ALERTS_FILE = HERE / "alerts.csv"
ANSWER_KEY_FILE = HERE / "answer_key.json"   # the truth, for checking PETROV afterwards
COLUMNS = ["alert_id", "time", "host", "user", "src_ip", "dest_ip", "alert_type", "severity", "mitre_tactic", "details"]


def generate(level="standard", seed=None):
    """Build a day of alerts, write alerts.csv and answer_key.json, and return the answer key."""
    seed = seed if seed is not None else random.randint(1, 99999)
    alerts, answer_key = DayBuilder(seed, level).build()
    answer_key.update(seed=seed, level=level)

    with open(ALERTS_FILE, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(alerts)
    ANSWER_KEY_FILE.write_text(json.dumps(answer_key, indent=2))

    print(f"Day #{seed} ({level}): wrote {len(alerts)} alerts to {ALERTS_FILE.name}")
    print(f"Hidden attacks: {len(answer_key['attacks'])}")
    return answer_key


def main():
    parser = argparse.ArgumentParser(description="Generate a day of fake security alerts for PETROV.")
    parser.add_argument("--level", choices=LEVELS, default="standard")
    parser.add_argument("--seed", type=int, default=None, help="repeat an exact day")
    args = parser.parse_args()
    generate(args.level, args.seed)


if __name__ == "__main__":
    main()
