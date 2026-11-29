# Linux local account created

Custom detection in Microsoft Sentinel (Defender portal) that alerts when `useradd` creates a new local account on a Linux host.

| Field | Value |
|---|---|
| Rule name | Linux local account created |
| Table | Syslog |
| Schedule | Every hour, 1 hour lookback |
| Severity | Medium |
| MITRE ATT&CK | Persistence, T1136.001 Create Account: Local Account |
| Entity mapping | Device, HostName, Computer |

## What it detects

A new local account on a Linux host is a common persistence step. An attacker with root can create a user so they can log back in later. Every account created with `useradd` writes one line to auth logs, which the Azure Monitor Agent forwards to the Syslog table.

Example log line:

`new user: name=evil_user, UID=995, GID=100, home=/home/evil_user, shell=/bin/bash, from=/dev/pts/1`

## Rule query

```kusto
Syslog
| where ProcessName has "useradd"
| where SyslogMessage has "new user"
| parse SyslogMessage with "new user: name=" NewUser ", UID=" Rest
| project TimeGenerated, Computer, NewUser
```

- `ProcessName has "useradd"` keeps only rows written by the useradd program.
- `SyslogMessage has "new user"` keeps the creation line and drops other useradd lines.
- `parse` cuts the account name out of the message into `NewUser`. The fixed text in quotes is matched exactly, and `Rest` soaks up everything after `UID=`.
- `project` keeps three columns so the alert carries only what the analyst needs.

Alert title: `Linux local account created: {{NewUser}} on {{Computer}}`

Alert description: `Account {{NewUser}} was created on {{Computer}} with useradd. Possible persistence.`

## How it was tested

The test was Atomic Red Team T1136.001, test 1 (Linux), run on `linux-machine`. It creates the account `evil_user` with `useradd`. The account was deleted afterwards with `userdel`.

| Run | Event time (UTC) | Result |
|---|---|---|
| First test | 28 Nov 2026, about 11:22 | Found by the hunt query. The new rule ran over 30 days of data on its first run, so it raised an initial alert for this event. |
| Fresh test | 29 Nov 2026, 09:28:51 | Hunt query shows the row at 14:58 IST. The rule page still shows one alert, and its Last activity moved to 29 Nov 14:58, so the fresh event was picked up by the rule. |

The portal shows IST (UTC+5:30). Syslog times from the host are UTC.

![Rule page](images/linux-account-2-rule-page.png)

![Hunt query showing both test events](images/linux-account-3-fresh-test.png)

## Limitations

- The rule runs hourly, so an alert can arrive up to about an hour after the event, plus ingestion time. The delay of the fresh test was not measured, because the new event merged into the existing alert and the original Generated time did not change.
- Any `useradd` fires the rule. A legitimate admin creating a service account looks the same as an attacker. Triage must check who ran it and whether a change was planned.
- The alert has no actor field. The account that ran sudo is in neighbouring `sudo` rows and has to be pulled with a separate query.
- Only the `auth` and `authpriv` facilities are collected. Account creation through tools that do not log via useradd is not covered.
- Only one lab VM was tested.

## Related

- Hunt query: `../kql/linux-account-created-hunt.kql`
- Rule query: `../kql/linux-account-created-rule.kql`
