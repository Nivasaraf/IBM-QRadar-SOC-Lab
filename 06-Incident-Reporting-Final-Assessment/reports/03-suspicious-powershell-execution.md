# Offense #2 · Suspicious PowerShell Execution

**Closed · Non-Issue** · 22 Dec 2026 · No escalation required

`Wincyberman1` ran an elevated PowerShell process through `cmd.exe` on Client 2. The argument `-ExecutionPolicy Bypass` triggered rule 03. The command instructed PowerShell to print the marker `SOC-LAB-POWERSHELL-TEST`, consistent with the [authorized execution test](../../04-Security-Simulations-Validation/README.md#suspicious-powershell-execution).

| Case detail | Finding |
|---|---|
| Initial risk | **Medium** · The alert identified a potentially suspicious argument on one endpoint. The account and command required verification. |
| Scope | 20 Dec 2026 · `WINCT-CYBERMAN2` (`192.168.1.24`) |
| QRadar index | Destination IP · `192.168.1.24` |
| Detection | [03 · Suspicious PowerShell Execution](../../03-Detection-Engineering/README.md#suspicious-powershell-execution) |
| ATT&CK coverage | [T1059.001 · PowerShell](https://attack.mitre.org/techniques/T1059/001/) |

## Which account ran the command?

The [offense summary](../../04-Security-Simulations-Validation/screenshots/07-suspicious-powershell-execution-offense-validation.png) associates `Wincyberman2` with the IP address and lists `Wincyberman1` under **Top 5 Users**. Searching by host and process name kept both accounts in scope.

**Lab context** · The active desktop session belonged to `Wincyberman2`. Of the two accounts, only `Wincyberman1` had permission to open Command Prompt. The operator used `Wincyberman1` credentials to launch PowerShell through CMD from that desktop.

| Evidence | Finding |
|---|---|
| [Windows Security 4688](../../05-Offense-Triage-Incident-Investigation/screenshots/12-powershell-process-creation-event-details.png) | Record `77752` identifies `Wincyberman1` as the creator, `cmd.exe` as the parent and `powershell.exe` as the new process. The command line contains the test marker. |
| [Sysmon 1](../../05-Offense-Triage-Incident-Investigation/screenshots/14-sysmon-powershell-process-creation-details.png) | `ParentUser` and `User` both identify `Wincyberman1`. The process ID (`7164`), parent ID (`6212`), logon ID (`0x352318`) and high integrity level agree with Security 4688. |
| [Sysmon ProcessGuid search](../../05-Offense-Triage-Incident-Investigation/screenshots/15-powershell-process-guid-activity-analysis.png) | Between 17:23 and 17:29 in QRadar, the search returned only the creation event. No linked child process or network connection appeared. |

## Assessment and response

**Benign True Positive** · The execution account, parent process and command line matched the planned test. The [Sysmon filters](../../01-Log-Collection/config/sysmonconfig.xml) cover selected child images and PowerShell network connections. A child outside those filters could go unrecorded. The filters also exclude PowerShell termination, so the exit time remains unknown.

**Escalation criteria** · Escalate unexplained use of alternate credentials, unexpected commands or suspicious follow-on activity. Preserve the command line, process GUID and parent details. Review the process tree and network activity with the endpoint owner.

[Investigation and AQL 05–07](../../05-Offense-Triage-Incident-Investigation/README.md#4-offense-2--suspicious-powershell-execution) · [Microsoft · Process creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) · [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## QRadar closure

![Offense 2 closed as Non-Issue with the analyst note distinguishing the desktop account from the PowerShell execution account](../screenshots/03-powershell-offense-closure.png)

[All reports and final assessment](../README.md) · [Project overview](../../README.md)
