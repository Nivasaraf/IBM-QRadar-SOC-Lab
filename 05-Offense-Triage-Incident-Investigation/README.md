# 05 – Offense Triage & Incident Investigation

**Status** · ✅ Completed

## Objective

Investigate the three QRadar offenses generated during [Stage 04](../04-Security-Simulations-Validation/README.md). Identify the account affected by a privileged group change, trace successful logons back to their source, and determine who ran PowerShell and what the command did.

## 1. Offense Triage & Prioritization

The review order reflects potential impact. The `Domain Admins` change took priority even though QRadar assigned the offense a lower magnitude.

| Priority | QRadar offense | Index value | Reason for priority | Key finding |
|---|---|---|---|---|
| 1 | [#3 · Privileged group membership](#2-offense-3--privileged-group-membership) | `Administrator` | A new account could gain domain-wide privileges. | The disabled account `SOC-Lab-Test` was added to and removed from `Domain Admins`, with no sign-ins observed in the search window. |
| 2 | [#1 · Successful logon after multiple failures](#3-offense-1--successful-logon-after-multiple-failures) | `Wincyberman2` | A successful logon after failures could indicate account misuse. | After local password failures, a Kerberos network logon to the domain controller matched rule 02. |
| 3 | [#2 · Suspicious PowerShell execution](#4-offense-2--suspicious-powershell-execution) | `192.168.1.24` | The alert involved one endpoint and the command’s impact was unclear. | `Wincyberman1` ran the authorized test command in an elevated PowerShell process. |

![QRadar All Offenses showing the three offense IDs, descriptions, index values and magnitudes](screenshots/01-offense-list-prioritization.png)

The searches below ran in **Log Activity → Advanced Search**. Each AQL block retains the time window and filters used in the corresponding capture.

## 2. Offense #3 · Privileged Group Membership

QRadar grouped both detections under the actor, `Administrator`. The [Custom Rules Engine (CRE) annotations](../04-Security-Simulations-Validation/screenshots/12.1-privileged-group-membership-offense-validation.png) identify rule 04 for account creation and rule 05 for the privileged group addition.

![Stage 04, screenshot 12 · Offense 3 indexed by Administrator with two event categories, User Account Added and Group Member Added](../04-Security-Simulations-Validation/screenshots/12-privileged-group-membership-offense-validation.png)

### Which account was added to Domain Admins?

The search included Windows events attributed to `Administrator` or containing the test account name, `SOC-Lab-Test`, in the payload. This captured changes where the account appeared as a group member. The group and rule columns distinguish the two additions.

<details>
<summary>AQL 01 · Reconstruct the administrator's activity</summary>

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS "Time",
       QIDNAME(qid) AS "Event",
       username,
       "Target Username",
       "Group Name",
       RULENAME(creeventlist) AS "Rules Triggered",
       sourceip
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Windows%'
  AND (username ILIKE 'Administrator' OR UTF8(payload) ILIKE '%SOC-Lab-Test%')
ORDER BY starttime
START '2026-12-20 17:20' STOP '2026-12-20 18:30'
```

</details>

**Result** · `Administrator` created `SOC-Lab-Test`, added it to `SOC-Lab-Standard` and then added it to `Domain Admins`. Rule 04 matched the creation. Only the `Domain Admins` addition matched [rule 05](../03-Detection-Engineering/README.md#privileged-group-membership-change).

![Administrator activity showing the same target account, two group additions and the matching custom rules](screenshots/02-administrator-timeline-aql.png)

**Membership verification** · The `RecordNumber` values in the domain controller’s Security log establish the order of the two changes. Both payloads identify `Administrator` as the subject, `SOC-Lab-Test` as the member and `Domain Admins` as the group.

| Event | Record number | Action |
|---|---|---|
| `4728` | `73127` | Member added. **Custom Rules** lists `SOC Lab - Privileged Group Membership Change`. |
| `4729` | `73130` | The same administrator removed the member. |

![Event 4728 showing the Domain Admins addition, record 73127 and the rule 05 match](screenshots/03-domain-admins-member-added-event-4728.png)

![Event 4729 showing the removal of SOC-Lab-Test from Domain Admins in record 73130](screenshots/04-domain-admins-member-removed-event-4729.png)

### Was the account enabled or used?

The next search followed `SOC-Lab-Test` across a wider window, regardless of who performed each action. It covered account lifecycle events, successful and failed logons, Kerberos requests and credential validation.

<details>
<summary>AQL 02 · Check account state changes and authentication activity</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name',
       username AS 'Username',
       "Target Username",
       sourceip AS 'Source IP',
       destinationip AS 'Destination IP'
FROM events
WHERE LOGSOURCETYPENAME(devicetype) ILIKE '%Windows%'
  AND UTF8(payload) ILIKE '%SOC-Lab-Test%'
  AND "Event ID" IN ('4720', '4722', '4725', '4726',
                     '4624', '4625', '4768', '4769', '4776')
ORDER BY starttime ASC
START '2026-12-20 17:20:00'
STOP '2026-12-21 00:00:00'
```

</details>

**Result** · The search returned only the account creation event (`4720`). No enablement or authentication event for `SOC-Lab-Test` appeared in the selected records.

![Account activity search returning only event 4720 for SOC-Lab-Test](screenshots/05-soc-lab-test-account-activity-aql.png)

**Account state** · In record `73018`, **New Account** identifies `SOC-Lab-Test` and **User Account Control** includes `Account Disabled`. The subject logon ID `0x845AF` also appears in both membership records, linking all three actions to the same administrator session on `WINSRV-CYBERMAN`.

![Event 4720 showing Administrator as the creator and the Account Disabled flag for SOC-Lab-Test](screenshots/06-account-creation-disabled-state-event-4720.png)

**Assessment** · The account was disabled at creation. The evidence confirms temporary privileged group membership and shows no use of the account within the search scope.

**Lab cleanup** · Following validation, the test account was removed from the Domain Admins group and subsequently deleted as part of the lab cleanup process.

## 3. Offense #1 · Successful Logon After Multiple Failures

The [offense summary](../04-Security-Simulations-Validation/screenshots/05-successful-logon-after-failures-offense-validation.png) lists two source IPs for `Wincyberman2`. The [CRE annotations](../04-Security-Simulations-Validation/screenshots/05.1-successful-logon-after-failures-offense-validation.png) link the failures to rule 01 and the subsequent success to rule 02.

![Stage 04, screenshot 04 · Windows events on Client 2 and the domain controller showing which successful logons matched rule 02](../04-Security-Simulations-Validation/screenshots/04-successful-logon-after-failures-correlation.png)

### Where did the account log on?

To trace `Wincyberman2` across systems, the query used the exact QRadar timestamps, log sources and QIDs from Stage 04 screenshots 04, 05 and 05.1. This isolated the relevant events for comparison by source, destination and logon type.

<details>
<summary>AQL 03 · Trace Wincyberman2 across Client 2 and the domain controller</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name',
       username AS 'Username',
       "Logon Type",
       sourceip AS 'Source IP',
       destinationip AS 'Destination IP',
       eventcount AS 'Event Count'
FROM events
WHERE username ILIKE 'Wincyberman2'
  AND (
    (
      LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINCT-CYBERMAN2'
      AND (
        (qid = 5000475 AND DATEFORMAT(starttime, 'HH:mm:ss')
          IN ('16:27:04', '16:44:22', '17:02:17'))
        OR
        (qid = 5000830 AND DATEFORMAT(starttime, 'HH:mm:ss') = '17:02:17')
      )
    )
    OR
    (
      LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINSRV-CYBERMAN'
      AND qid = 5000830
      AND DATEFORMAT(starttime, 'HH:mm:ss') IN ('17:02:38', '17:03:38')
    )
  )
ORDER BY starttime ASC
START '2026-12-20 16:27:00'
STOP '2026-12-20 17:04:00'
```

</details>

**Result** · Client 2 recorded the failures, unlock and cached logon. Only the domain controller’s type `3` network logons matched [rule 02](../03-Detection-Engineering/README.md#successful-logon-after-multiple-failures).

| Windows event | Logon type | Source IP | Destination |
|---|---|---|---|
| `4625` · Failure | `2` · Interactive | `127.0.0.1` | `WINCT-CYBERMAN2` · `192.168.1.24` |
| `4624` · Success | `7` · Unlock | `192.168.1.24` | `WINCT-CYBERMAN2` · `192.168.1.24` |
| `4624` · Success | `11` · CachedInteractive | `127.0.0.1` | `WINCT-CYBERMAN2` · `192.168.1.24` |
| `4624` · Success | `3` · Network | `192.168.1.24` | `WINSRV-CYBERMAN` · `192.168.1.10` |

![Wincyberman2 logons by source, destination, logon type and event count at the selected timestamps](screenshots/07-user-authentication-activity-analysis.png)

**Successful logon** · Domain controller record `72644` confirms Kerberos authentication for `WINCYBERMAN\Wincyberman2` from Client 2. **Custom Rules** lists `SOC Lab - Successful Logon After Multiple Failures`.

![Domain controller event 4624 showing a type 3 Kerberos logon from Client 2 and the rule 02 match](screenshots/08-successful-network-logon-event-details.png)

**Failed logon** · Client 2 record `77514` shows a local interactive attempt from `127.0.0.1`. Substatus `0xC000006A` narrows the general failure status `0xC000006D` to an incorrect password.

<details>
<summary>Event details · Windows Security 4625 on Client 2</summary>

![Client 2 event 4625 showing the interactive logon type, loopback source and incorrect password substatus](screenshots/09-failed-logon-event-details.png)

</details>

### Did the other attempts fail for the same reason?

The second query used `REPLACEALL` to extract and compare **Failure Information** across all three groups of `4625` events.

<details>
<summary>AQL 04 · Compare failure details across the selected logons</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       username AS 'Username',
       "Logon Type",
       sourceip AS 'Source IP',
       destinationip AS 'Destination IP',
       eventcount AS 'Event Count',
       REPLACEALL('(?is)^.*?Failure Information:\s*|\s+Process Information:.*$',
                  UTF8(payload), '') AS 'Failure Details'
FROM events
WHERE qid = 5000475
  AND username ILIKE 'Wincyberman2'
  AND LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINCT-CYBERMAN2'
  AND DATEFORMAT(starttime, 'HH:mm:ss') IN ('16:27:04', '16:44:22', '17:02:17')
ORDER BY starttime ASC
START '2026-12-20 16:27:00'
STOP '2026-12-20 17:03:00'
```

</details>

**Result** · All 11 records share the same workstation, logon type, source address and substatus (`0xC000006A`). Two [coalesced records](../04-Security-Simulations-Validation/README.md#five-event-threshold) each represent two events, so `Event Count` totals **13 failed logons**.

![Failure details and event counts for the three groups of local attempts by Wincyberman2](screenshots/10-failed-logon-pattern-analysis.png)

**Assessment** · All selected logon failures resulted from incorrect passwords entered on Client 2. The network logon that matched rule 02 originated from the same workstation. This does not establish account compromise.

## 4. Offense #2 · Suspicious PowerShell Execution

QRadar indexed the offense by destination IP `192.168.1.24`. **Offense Source Summary** lists `Wincyberman2` for this IP, while **Top 5 Users** lists `Wincyberman1`. The [CRE annotation](../04-Security-Simulations-Validation/screenshots/07.1-suspicious-powershell-execution-offense-validation.png) identifies rule 03, `SOC Lab - Suspicious PowerShell Execution`.

![Stage 04, screenshot 07 · Offense 2 showing Wincyberman2 in the source summary and Wincyberman1 under Top 5 Users](../04-Security-Simulations-Validation/screenshots/07-suspicious-powershell-execution-offense-validation.png)

### Who launched PowerShell and what did it run?

The search selected `powershell.exe` process creation events on Client 2 during the alert window. Omitting a username filter allowed either account to appear in the results.

<details>
<summary>AQL 05 · Identify the PowerShell process and the matching rule</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name',
       username AS 'Username',
       "Process Name",
       sourceip AS 'Source IP',
       destinationip AS 'Destination IP',
       RULENAME(creEventList) AS 'Matched Rules',
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE qid = 5000862
  AND LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINCT-CYBERMAN2'
  AND "Process Name" ILIKE 'powershell.exe'
ORDER BY starttime ASC
START '2026-12-20 17:24:00'
STOP '2026-12-20 17:25:00'
```

</details>

**Result** · One Windows Security `4688` event matched `SOC Lab - Suspicious PowerShell Execution`. The event identifies `Wincyberman1` as the process creator.

![Client 2 process creation search showing powershell.exe, Wincyberman1 and the rule 03 match](screenshots/11-powershell-process-creation-search.png)

**Command line** · Record `77752` identifies `cmd.exe` as the parent process. The `-ExecutionPolicy Bypass` argument satisfied [rule 03](../03-Detection-Engineering/README.md#suspicious-powershell-execution). The command instructed PowerShell to print a lab marker.

```powershell
powershell.exe -ExecutionPolicy Bypass -Command "Write-Output 'SOC-LAB-POWERSHELL-TEST'"
```

![Event 4688 showing the creator, parent process, PowerShell command line and elevation details](screenshots/12-powershell-process-creation-event-details.png)

**Lab context** · The simulation was performed from an active `Wincyberman2` desktop session on Client 2. Of the two accounts, only `Wincyberman1` was authorized to open Command Prompt under the lab’s access policy. PowerShell was therefore launched through CMD using `Wincyberman1` credentials.

### Do Windows Security and Sysmon describe the same process?

The next query searched both sources for the command marker on Client 2. QRadar displayed `N/A` for the Sysmon process and parent names, so the comparison used the raw payloads.

<details>
<summary>AQL 06 · Correlate Windows Security 4688 and Sysmon 1 by command marker</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name',
       username AS 'Username',
       "Process Name",
       "Parent Process Name",
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINCT-CYBERMAN2'
  AND "Event ID" IN ('4688', '1')
  AND UTF8(payload) ILIKE '%SOC-LAB-POWERSHELL-TEST%'
ORDER BY starttime ASC
START '2026-12-20 17:23:00'
STOP '2026-12-20 17:26:00'
```

</details>

**Result** · The search returned one Windows Security event and one Sysmon event. Both contain the same command line. The process and parent IDs match after converting the hexadecimal Windows IDs to decimal.

<details>
<summary>Search results · Windows Security 4688 and Sysmon 1 for the same command marker</summary>

![Windows Security 4688 and Sysmon 1 returned for the same command marker on Client 2](screenshots/13-powershell-security-sysmon-correlation.png)

</details>

| Field | Windows Security `4688` | Sysmon `1` |
|---|---|---|
| Execution account | Creator Subject · `WINCYBERMAN\Wincyberman1` | User · `WINCYBERMAN\Wincyberman1` |
| PowerShell process ID | `0x1bfc` | `7164` |
| Parent process ID (`cmd.exe`) | `0x1844` | `6212` |
| Logon ID | `0x352318` | `0x352318` |
| Integrity level | High Mandatory Level | High |

Windows Security and Sysmon confirmed that the parent and child processes executed under `Wincyberman1`. Sysmon identifies the account in both **ParentUser** (`cmd.exe`) and **User** (`powershell.exe`).

![Sysmon process creation payload showing User, ParentUser, process IDs, integrity level and ProcessGuid](screenshots/14-sysmon-powershell-process-creation-details.png)

### What activity followed the launch?

The final search used the PowerShell `ProcessGuid` from Sysmon event `1`. Searching the full payload also covers `ParentProcessGuid` in child process records. The event filter included process creation (`1`), network connections (`3`) and process termination (`5`).

<details>
<summary>AQL 07 · Check Sysmon activity for the PowerShell process GUID</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name',
       username AS 'Username',
       sourceip AS 'Source IP',
       destinationip AS 'Destination IP',
       destinationport AS 'Destination Port',
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINCT-CYBERMAN2'
  AND "Event ID" IN ('1', '3', '5')
  AND UTF8(payload) ILIKE '%Microsoft-Windows-Sysmon%'
  AND UTF8(payload) ILIKE '%1eadac2a-3978-6b28-d301-000000001a00%'
ORDER BY starttime ASC
START '2026-12-20 17:23:00'
STOP '2026-12-20 17:29:00'
```

</details>

**Result** · Only the original PowerShell creation event matched. The search returned no child process or network connection associated with this GUID in the selected window.

![Sysmon GUID search returning only the original PowerShell process creation event](screenshots/15-powershell-process-guid-activity-analysis.png)

**Coverage** · The [lab Sysmon configuration](../01-Log-Collection/config/sysmonconfig.xml) collects network connections for `powershell.exe`, limits process creation to selected images and excludes PowerShell termination events. The results cannot establish when the process exited.

**Assessment** · `Wincyberman1` ran an elevated PowerShell process on Client 2. The execution policy argument triggered the alert, and the command was consistent with the authorized lab test.

## References

- IBM QRadar · [AQL data retrieval functions](https://www.ibm.com/docs/en/qsip/7.6.0?topic=language-aql-data-retrieval-functions)
- Microsoft Learn · [Account creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720) · [Security group changes](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management)
- Microsoft Learn · [4624 – Logon types](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [4625 – Failure codes](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- Microsoft Learn · [4688 – Process creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) · [Sysmon event IDs and filtering](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## Outcome

All three offenses were consistent with the controlled simulations in Stage 04. The evidence links the privileged group change to `SOC-Lab-Test`, the network logon to `Wincyberman2` and the PowerShell process to `Wincyberman1`.

**Next stage** · [06 – Incident Reporting & Final Assessment](../06-Incident-Reporting-Final-Assessment/README.md)

[Back to project overview](../README.md)
