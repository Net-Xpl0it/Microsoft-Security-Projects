# Fileless Attack Chain on Windows: mshta, PowerShell Cradle, Run Key

## Summary

A chain of fileless techniques was run on Win-1 with Atomic Red Team: a PowerShell download cradle, `mshta` fetching a remote scriptlet, and persistence through the `Run` registry key and the Startup folder. The commands were found in the Windows process creation events (EventID 4688) in Microsoft Sentinel (workspace `law-soc`), which carry the full command line, and later covered by a near-real-time detection rule.

## MITRE ATT&CK

| Tactic | Technique | ID |
|---|---|---|
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 |
| Defense Evasion | System Binary Proxy Execution: Mshta | T1218.005 |
| Persistence | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | T1547.001 |

## Simulation

- VM: Win-1
- Tool: Atomic Red Team, tests covering the behaviours in the table below
- Performed by: `Win-1\azureuser1`
- Simulation date: 18 Nov 2026, 13:18 to 13:21 IST (07:48 to 07:51 UTC)
- Fresh test: 23 Nov 2026, Atomic Red Team T1218.005 test 2 (mshta runs VBScript that launches a local PowerShell command), to check that the rule catches new activity

## Evidence

| Behaviour seen | MITRE technique |
|---|---|
| PowerShell download cradle (`IEX` with `DownloadString`) | T1059.001 |
| `mshta` fetching a remote scriptlet | T1218.005 |
| `REG ADD` into the `CurrentVersion\Run` key | T1547.001 |
| `mshta.exe` opening a `.hta` file from the Startup folder | T1218.005, T1547.001 |

The Defender portal displays times in IST (UTC+5:30). Windows event times in queries are UTC.

The hunt returned 40 rows for the five-minute window:

![Hunt result showing the attack chain on Win-1](../../detections/images/fileless-1-hunt-chain.png)

`mshta.exe` opening a file from the Startup folder (13:19:08 IST):

![mshta opening a file from the Startup folder](../../detections/images/fileless-3c-startup-hta-row.png)

## Detection logic

Process creation events record the full command line, so the hunt looks at what was run instead of at files on disk. It keeps events on Win-1 in the five-minute window whose command line mentions `powershell`, `mshta`, `reg`, `rundll32` or `regsvr32`, and drops rows where the new process is `powershell.exe` itself.

```kusto
SecurityEvent
| where TimeGenerated between (datetime(2026-11-18 07:47) .. datetime(2026-11-18 07:52))
| where EventID == 4688
| where Computer == "Win-1"
| where CommandLine has_any ("powershell", "mshta", "reg", "rundll32", "regsvr32")
| where NewProcessName !endswith "powershell.exe"
| project TimeGenerated, NewProcessName, CommandLine
| sort by TimeGenerated asc
```

The rule that alerts on this behaviour, its settings, its validation and its limitations are in [the detection write-up](../../detections/fileless-chain-rule.md).

## What this does not show

- It needs command line logging in 4688 events, which depends on the audit policy.
- The hunt has a fixed time window and a fixed computer name. It answers what happened on Win-1 in those five minutes and does not search other hosts or other times.
- All commands ran under one local account, `Win-1\azureuser1`, so the hunt cannot show how an attacker got access to it.
