# Detections

Rules that run on their own and raise alerts, built from the hunting queries in [events](../events/) and [kql](../kql/).

| Detection | Platform | Runs | Severity | MITRE ATT&CK | Write-up |
|-----------|----------|------|----------|--------------|----------|
| RDP brute force: multiple failed logons | Microsoft Sentinel scheduled query rule | Every 5 minutes, 10 minute lookback | Medium | T1110 | [Below](#rdp-brute-force---multiple-failed-logons) |
| Fileless attack chain | Microsoft Defender custom detection | Continuous (near real time) | High | T1059.001, T1218.005, T1547.001 | [fileless-chain-rule.md](fileless-chain-rule.md) |
| Local account created (ghost account) | Microsoft Defender custom detection | Continuous (near real time) | Medium | T1136.001 | [ghost-account-rule.md](ghost-account-rule.md) |
| SSH brute force: repeated invalid-user attempts | Microsoft Defender custom detection (scheduled) | Every hour, 1 hour lookback | Medium | T1110 | [ssh-brute-force-rule.md](ssh-brute-force-rule.md) |
| Linux local account created: useradd | Microsoft Defender custom detection (scheduled) | Every hour, 1 hour lookback | Medium | T1136.001 | [linux-account-created-rule.md](linux-account-created-rule.md) |

Not yet a rule: accounts that are created and deleted within seconds. That hunting query is in [events/ghost-account](../events/ghost-account/). The rule below alerts on the account creation itself.

## RDP Brute Force - Multiple Failed Logons

A Scheduled query rule in Microsoft Sentinel, built from the hunting query
in [events/rdp-bruteforce](../events/rdp-bruteforce/) and turned into a
live, recurring detection rather than a one-off query.

![Rule configuration](images/rdp-1-rule-config.png)

### Configuration
- **Severity:** Medium
- **MITRE ATT&CK:** Credential Access, T1110 - Brute Force
- **Schedule:** runs every 5 minutes, looking back 10 minutes
- **Threshold:** alerts if the query returns more than 0 rows
- **Event grouping:** all matching rows from one run are grouped into a
  single alert, since each row already represents a qualifying burst (5+
  failures in a 1-minute window) rather than an individual failed logon

```kql
SecurityEvent
| where EventID == 4625
| where LogonType == 3
| summarize Failures = count() by Computer, IpAddress, bin(TimeGenerated, 1m)
| where Failures >= 5
```

### Validation
The rule was tested against real Hydra traffic generated in this lab, not
just reviewed on paper. Raw `SecurityEvent` rows confirmed the failed
logons landed correctly before the rule was checked:

![Raw evidence](images/rdp-3-raw-evidence.png)

The rule picked this up and created incidents in Microsoft Sentinel:

![Incident fired](images/rdp-2-incident-fired.png)

### Note
The rule was run against three separate manual Hydra test runs, producing
three separate incidents, one per run, since the rule's own alert
grouping setting is left disabled. A single sustained attack within one
run would still correctly collapse into one alert, because of the event
grouping setting. Separate attack runs, even close together in time,
still produce separate incidents unless alert grouping (which groups
alerts across multiple rule runs) is explicitly enabled.

## Fileless Attack Chain

A near-real-time custom detection rule in the Microsoft Defender portal, running on the `SecurityEvent` table of the Sentinel workspace. It matches process creation events (EventID 4688) whose command line shows `mshta`, a PowerShell download cradle (`IEX` with `DownloadString`), or `reg.exe` adding a Run key.

- **Severity:** High
- **MITRE ATT&CK:** T1059.001, T1218.005, T1547.001
- **Query:** [kql/fileless-chain-rule.kql](../kql/fileless-chain-rule.kql)
- **Hunt that led to it:** [kql/fileless-chain-hunt.kql](../kql/fileless-chain-hunt.kql)
- **Validation:** on creation the rule raised 4 High alerts from the 18 Nov 2026 Atomic Red Team activity on Win-1, grouped into one case. A fresh test on 23 Nov 2026 (Atomic T1218.005 test 2) matched within minutes but merged into the existing alerts rather than creating a new one, so only an upper bound (about 15 minutes) on the detection delay could be measured.

Full write-up with evidence, design decisions and limitations: [fileless-chain-rule.md](fileless-chain-rule.md)

## Local Account Created (Ghost Account)

A near-real-time custom detection rule in the Microsoft Defender portal, running on the `SecurityEvent` table of the Sentinel workspace. It alerts on every EventID 4720 (a user account was created), because local account creation on a server is rare and can indicate persistence.

- **Severity:** Medium
- **MITRE ATT&CK:** T1136.001
- **Query:** [kql/ghost-account-rule.kql](../kql/ghost-account-rule.kql)
- **Hunt that led to it:** [events/ghost-account](../events/ghost-account/)
- **Validation:** on creation the rule raised 1 Medium alert from the 17 Nov 2026 account creation on Win-2. A fresh test on 23 Nov 2026 (Atomic T1136.001 test 4) raised a new alert about 4 minutes 20 seconds after the account was created.

Full write-up: [ghost-account-rule.md](ghost-account-rule.md)

## SSH Brute Force: Repeated Invalid-User Attempts

A scheduled custom detection rule in the Microsoft Defender portal, running on the `Syslog` table of the Sentinel workspace. It alerts when one source makes 5 or more invalid-user SSH attempts against linux-machine within one hour.

- **Severity:** Medium
- **MITRE ATT&CK:** T1110
- **Query:** [kql/ssh-brute-force-rule.kql](../kql/ssh-brute-force-rule.kql)
- **Hunt used to validate it:** [kql/ssh-brute-force-hunt.kql](../kql/ssh-brute-force-hunt.kql)
- **Validation:** on creation the rule ran once over 30 days of data and raised one Medium alert with 12 attempts. A fresh test on 27 Nov 2026 (5 attempts typed by hand from Win-1) raised a new alert generated at 12:00:59 UTC, about 12 minutes after the last logged attempt. The test did not record whether that run was the hourly schedule or a manual Run.

Full write-up: [ssh-brute-force-rule.md](ssh-brute-force-rule.md)

## Linux Local Account Created

A scheduled custom detection rule in the Microsoft Defender portal, running on the `Syslog` table of the Sentinel workspace. It alerts when `useradd` creates a new local account on a Linux host (MITRE T1136.001, Persistence).

- **Query:** [kql/linux-account-created-rule.kql](../kql/linux-account-created-rule.kql)
- **Hunt used to validate it:** [kql/linux-account-created-hunt.kql](../kql/linux-account-created-hunt.kql)
- **Validation:** on creation the rule ran once over 30 days of data and alerted on the 28 Nov test. A fresh test on 29 Nov 2026 at 09:28:51 UTC moved the alert's Last activity to 14:58 IST. The delay was not measured.

Full write-up: [linux-account-created-rule.md](linux-account-created-rule.md)

## Coverage by MITRE ATT&CK

What the five rules cover, and what they do not. "Tested on" means the attack simulation that was run against that host.

| Tactic | Technique | Windows (tested on Win-1 and Win-2) | Linux (tested on linux-machine) |
|---|---|---|---|
| Credential Access | T1110 Brute Force | RDP brute force (`SecurityEvent`, EventID 4625) | SSH brute force (`Syslog`, sshd invalid-user lines) |
| Execution | T1059.001 PowerShell | Fileless attack chain | Not covered |
| Defense Evasion | T1218.005 Mshta | Fileless attack chain | Not covered |
| Persistence | T1547.001 Run keys and Startup folder | Fileless attack chain | Not covered |
| Persistence | T1136.001 Local account | Ghost account (account created and deleted) | Linux local account created (`useradd`) |
| Persistence | T1053.003 Cron | Not applicable | Not covered: the `cron` facility is not collected, see [troubleshooting](../troubleshooting.md) |

Gaps worth closing next: cron persistence on Linux (needs the `cron` facility added to the data collection rule), and anything on the identity side, which is the subject of the next lab.
