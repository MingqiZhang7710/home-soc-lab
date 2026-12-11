# Execute windows from run-log.csv / kali-run-log.csv (UTC)
TESTS = [
    ("T1082", "System Information Discovery", "2026-12-10T00:18:58", "2026-12-10T00:19:07", "win-victim"),
    ("T1087.001", "Enumerate local accounts", "2026-12-10T00:20:07", "2026-12-10T00:20:09", "win-victim"),
    ("T1059.001a", "PowerShell encoded command", "2026-12-10T00:21:09", "2026-12-10T00:21:15", "win-victim"),
    ("T1059.001b", "PowerShell fileless from registry", "2026-12-10T00:22:15", "2026-12-10T00:22:21", "win-victim"),
    ("T1053.005", "Scheduled task", "2026-12-10T00:23:21", "2026-12-10T00:23:22", "win-victim"),
    ("T1547.001", "Registry Run key", "2026-12-10T00:24:22", "2026-12-10T00:24:24", "win-victim"),
    ("T1543.003", "Service install sc.exe", "2026-12-10T00:25:24", "2026-12-10T00:25:26", "win-victim"),
    ("T1136.001", "Create local user", "2026-12-10T00:26:26", "2026-12-10T00:26:27", "win-victim"),
    ("T1003.001", "LSASS dump comsvcs", "2026-12-10T00:27:27", "2026-12-10T00:27:31", "win-victim"),
    ("T1218.011", "Rundll32 vbscript", "2026-12-10T02:16:06", "2026-12-10T02:16:09", "win-victim"),
    ("T1218.005", "Mshta vbscript", "2026-12-10T02:17:09", "2026-12-10T02:17:11", "win-victim"),
    ("T1105", "certutil download", "2026-12-10T02:18:11", "2026-12-10T02:18:14", "win-victim"),
    ("T1070.001", "Clear Security log", "2026-12-10T02:19:14", "2026-12-10T02:19:14", "win-victim"),
    ("T1046", "nmap scan", "2026-12-10T02:26:32", "2026-12-10T02:26:40", "sensor"),
    ("T1110.001", "hydra SSH", "2026-12-10T02:26:48", "2026-12-10T02:27:34", "sensor"),
]
