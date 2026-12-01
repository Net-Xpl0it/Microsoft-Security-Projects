# Linux Account Creation with useradd

## Summary

A local account named `evil_user` was created on linux-machine with `useradd` using Atomic Red Team, then deleted with `userdel`. The activity was found in the Syslog table of Microsoft Sentinel (workspace `law-soc`) and later covered by a scheduled detection rule.

## MITRE ATT&CK

| Tactic | Technique | ID |
|---|---|---|
| Persistence | Create Account: Local Account | T1136.001 |

## Simulation

- VM: linux-machine (Ubuntu 24.04.5)
- Tool: Atomic Red Team, technique T1136.001, test 1 (Linux useradd). Only the atomics folder was cloned, so the test commands were read from the test file and run in the shell.
- Account created: `evil_user`
- Run through: `sudo`, from the `azureuser` account
- First test: 28 Nov 2026
- Repeat test: 29 Nov 2026, 09:28:51 UTC, to check that the rule catches fresh activity

## Evidence

Each sudo command leaves a block of Syslog rows: the `sudo` row (who ran what), a PAM session open, the program's own row, and a PAM session close. PAM (Pluggable Authentication Modules) is the Linux login and privilege layer, and its `pam_unix(sudo:session)` lines mark a sudo session opening and closing.

| ProcessName | What the row shows |
|---|---|
| sudo | `azureuser` ran the command as root |
| useradd | `new user: name=evil_user, UID=995, GID=100, home=/home/evil_user, shell=/bin/bash, from=/dev/pts/1` |
| userdel | `delete user 'evil_user'` |

| Run | Syslog TimeGenerated (UTC) | Portal time (IST) |
|---|---|---|
| First test | 28 Nov 2026, 11:22:20 | 28 Nov 2026 16:52:20 |
| Repeat test | 29 Nov 2026, about 09:28 | 29 Nov 2026 14:58 |

The Defender portal displays times in IST (UTC+5:30). Syslog times from the host are UTC.

Hunt result showing both creations:

![Hunt result with both creations](../../detections/images/linux-account-3-fresh-test.png)

## Detection logic

The useradd line is the signal. It names the new account, its UID and the terminal it came from. The query keeps rows written by `useradd` that contain `new user`, and `parse` cuts the account name out of the message.

```kusto
Syslog
| where ProcessName has "useradd"
| where SyslogMessage has "new user"
| parse SyslogMessage with "new user: name=" NewUser ", UID=" Rest
| project TimeGenerated, Computer, NewUser
```

The rule version of this query, its settings and its limitations are in [the detection write-up](../../detections/linux-account-created-rule.md).

## What this does not show

- Only `auth` and `authpriv` facilities are collected. Cron activity from the same machine never reaches Sentinel, so a persistence attempt through cron would be missed.
- The useradd row does not name the actor. That comes from the neighbouring `sudo` row.
