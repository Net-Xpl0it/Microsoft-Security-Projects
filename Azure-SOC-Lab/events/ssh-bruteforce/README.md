# SSH Brute Force: Repeated Invalid-User Attempts

## Summary

Repeated SSH login attempts for an account that does not exist were made against linux-machine from Win-1. The attempts were found in the Syslog table of Microsoft Sentinel (workspace `law-soc`) and later covered by a scheduled detection rule.

## MITRE ATT&CK

| Tactic | Technique | ID |
|---|---|---|
| Credential Access | Brute Force | T1110 |

## Simulation

- Source: Win-1
- Target: linux-machine (Ubuntu 24.04.5)
- Method: SSH login attempts typed by hand
- Account tried: `fakeadmin`, which does not exist on linux-machine, so sshd logs each attempt as `Invalid user`
- Date: 27 Nov 2026

## Evidence

All 21 attempts in the Syslog table were for `fakeadmin`. They came in four bursts, counted with the query below:

| Burst | Attempts | First attempt (IST) | Last attempt (IST) | First attempt (UTC) |
|---|---|---|---|---|
| 1 | 2 | 13:48:35 | 13:49:57 | 08:18:35 |
| 2 | 10 | 14:06:52 | 14:07:05 | 08:36:52 |
| 3 | 5 | 17:18:48 | 17:18:54 | 11:48:48 |
| 4 | 4 | 17:34:42 | 17:34:48 | 12:04:42 |

The Defender portal displays times in IST (UTC+5:30). Syslog times from the host are UTC.

The source address is parsed by the query but not shown, so no address appears here. The alert screenshots for the rule are in [the detection write-up](../../detections/ssh-brute-force-rule.md).

## Detection logic

Each failed attempt for a nonexistent account writes one sshd line:

`Invalid user <name> from <source address> port <port>`

The query keeps these lines, parses out the account name, the source address and the port, and counts attempts per account in 30-minute windows.

```kusto
Syslog
| where TimeGenerated >= ago(7d)
| where ProcessName == "sshd"
| where SyslogMessage startswith "Invalid user"
| parse SyslogMessage with "Invalid user " User " from " SrcIp " port " Port:int
| summarize attempts = count(), First = min(TimeGenerated), Last = max(TimeGenerated) by User, bin(TimeGenerated, 30m)
| sort by TimeGenerated asc
```

The rule version of this query counts attempts per source. Its settings, validation and limitations are in [the detection write-up](../../detections/ssh-brute-force-rule.md).

## What this does not show

- Only attempts for accounts that do not exist produce `Invalid user`. Wrong passwords for a real account are logged differently and are not counted by this query.
- Burst 4 has 4 attempts, one below the rule's threshold of 5.
