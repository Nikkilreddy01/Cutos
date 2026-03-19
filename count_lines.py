import os
files = {
    "SSH.log": r"c:\CLIF\agents\Data\Latest_Dataset\01_Syslog\SSH.log",
    "Linux.log": r"c:\CLIF\agents\Data\Latest_Dataset\01_Syslog\Linux.log",
    "OpenSSH_2k.log": r"c:\CLIF\agents\Data\Latest_Dataset\01_Syslog\OpenSSH_2k.log",
    "csic_database.csv": r"c:\CLIF\agents\Data\Latest_Dataset\08_Web_Server\csic_database.csv",
    "cicids2017.csv": r"c:\CLIF\agents\Data\Latest_Dataset\10_IDS_IPS\cicids2017_stratified.csv",
    "UNSW-NB15_1.csv": r"c:\CLIF\agents\Data\Latest_Dataset\03_Firewall\UNSW-NB15_1.csv",
}
for name, path in files.items():
    if os.path.exists(path):
        with open(path, "r", errors="replace") as f:
            count = sum(1 for _ in f)
        print(f"{name}: {count:,} lines")
    else:
        print(f"{name}: MISSING")
