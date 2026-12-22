# 02 – Event Analysis & AQL

**Status** · ✅ Completed

## Objective

Use Ariel Query Language (AQL) to trace logons, process execution, directory changes, and network activity across the [Windows sources onboarded in stage 01](../01-Log-Collection/README.md). Compare QRadar fields with raw payloads before using them in rules.

## Environment

| Component | Configuration |
|---|---|
| SIEM | IBM QRadar Community Edition 7.6.0 FP1 |
| Windows log sources | `WindowsAuthServer @ WINSRV-CYBERMAN`, `WindowsAuthServer @ WINCT-CYBERMAN1`, `WindowsAuthServer @ WINCT-CYBERMAN2` |
| Telemetry | Windows Security on all three hosts, Sysmon on both clients |
| Interface | Log Activity → Advanced Search |
| Search windows | Last 24 hours and last 7 days, relative to each captured search |

## 1. Log Source Analysis

### Windows Log Source Distribution

Summing `eventcount` by log source gives the Windows event volume for each host, including events that QRadar stores together.

```sql
SELECT LOGSOURCENAME(logsourceid) AS 'Log Source',
       SUM(eventcount) AS 'Total Events'
FROM events
WHERE LOGSOURCENAME(logsourceid) LIKE 'WindowsAuthServer%'
GROUP BY logsourceid
ORDER BY "Total Events" DESC
LAST 24 HOURS
```

| Log source | Events |
|---|---:|
| WINSRV-CYBERMAN | 2,676 |
| WINCT-CYBERMAN2 | 1,089 |
| WINCT-CYBERMAN1 | 976 |
| **Total** | **4,741** |

All three sources reported events in the same 24-hour window. The domain controller contributed 56% of the total.

![AQL event totals by Windows log source over 24 hours](screenshots/01-aql-log-source-distribution.png)

## 2. Authentication Analysis

### Failed Logon Search

The search retrieved Security event `4625` and the raw payload for each failed Windows logon.

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       username AS 'Username',
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE LOGSOURCENAME(logsourceid) LIKE 'WindowsAuthServer%'
  AND "Event ID" = '4625'
ORDER BY starttime DESC
LAST 24 HOURS
```

Two records appeared, one for `Wincyberman1` on Client 1 and one for `Wincyberman2` on Client 2.

![Failed Windows logons from both clients over 24 hours](screenshots/02-aql-failed-logon-search.png)

### Failed Logon Payload Analysis

Opening the Client 2 result showed QRadar QID `5000475`. The substatus identified an incorrect password during an interactive logon.

| Field | Observed value |
|---|---|
| Event ID | 4625 |
| Account | `WINCYBERMAN\Wincyberman2` |
| Logon type | 2 (Interactive) |
| Source / destination IP | `127.0.0.1` / `192.168.1.24` |
| Status / substatus | `0xC000006D` / `0xC000006A` (incorrect password) |
| Log source | `WindowsAuthServer @ WINCT-CYBERMAN2` |

![Client 2 event 4625 with logon type 2 and incorrect-password substatus](screenshots/03-aql-failed-logon-event-analysis.png)

### Authentication Event Correlation

The search isolates events `4625` and `4624` for `Wincyberman2` on Client 2.

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name', username AS 'Username', "Logon Type",
       sourceip AS 'Source IP', destinationip AS 'Destination IP'
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINCT-CYBERMAN2'
  AND username ILIKE 'Wincyberman2'
  AND "Event ID" IN ('4624', '4625')
ORDER BY starttime ASC
LAST 24 HOURS
```

The records show a failed interactive logon, followed by a cached interactive logon (type 11) and an unlock (type 7). The username and host link these records to one account.

![Interactive logon failure, cached logon and unlock for the same account on Client 2](screenshots/04-aql-authentication-event-correlation.png)

## 3. Process Execution Analysis

### Windows Process Creation Search

The process search restricted Security event `4688` to selected executables and returned the raw payload for command-line inspection.

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID", username AS 'Username', "Process Name",
       "Process Path",
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE LOGSOURCENAME(logsourceid) LIKE 'WindowsAuthServer%'
  AND "Event ID" = '4688'
  AND "Process Name" IN ('cmd.exe', 'powershell.exe', 'whoami.exe', 'net.exe', 'ipconfig.exe')
ORDER BY starttime DESC
LAST 24 HOURS
```

QRadar returned `cmd.exe` under `Wincyberman1` on Client 2 and `powershell.exe` under `Administrator` on the domain controller.

![Process creation search with executable names and paths on two hosts](screenshots/05-aql-process-execution-search.png)

### Windows Process Creation Payload Analysis

This command ran in PowerShell on Client 2. Its unique text made the execution easy to find in both providers.

```powershell
cmd.exe /c echo SOC-AUDIT-WINCT-CYBERMAN2
```

Opening the Client 2 result showed QID `5000862`, the full command line, new process ID `0x199c` (6556), and PowerShell creator process ID `0x2e70` (11888). The [PowerShell rule](../03-Detection-Engineering/README.md#suspicious-powershell-execution) checks the raw payload for command-line arguments.

![Security event 4688 showing the command marker and process identifiers](screenshots/06-aql-process-creation-event-analysis.png)

### Sysmon Process Creation

Opening the Sysmon event `1` returned by the [combined search](#windows-security-and-sysmon-process-correlation) showed the same command marker, user, process ID, and parent process ID. Sysmon also supplied a process GUID, integrity level, and SHA-256 hash.

![Sysmon process creation with PID 6556 and parent PID 11888](screenshots/07-aql-sysmon-process-creation-analysis.png)

### Windows Security and Sysmon Process Correlation

The query looked for the marker on Client 2 in both event types.

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name', username AS 'Username',
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINCT-CYBERMAN2'
  AND "Event ID" IN ('4688', '1')
  AND UTF8(payload) ILIKE '%SOC-AUDIT-WINCT-CYBERMAN2%'
ORDER BY starttime ASC
LAST 24 HOURS
```

Both records identify `WINCT-CYBERMAN2`, the same command marker, PID `6556`, and parent PID `11888`. These fields tie the two providers' records to one execution.

![Security and Sysmon records for the same marked command on Client 2](screenshots/08-aql-process-event-correlation.png)

## 4. Active Directory Analysis

### Account Lifecycle

The domain-controller query retrieved account creation, changes, and deletion. The `Target Username` column identified the [temporary account from stage 01](../01-Log-Collection/README.md#active-directory-account-management).

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name', username AS 'Username', "Target Username",
       sourceip AS 'Source IP',
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINSRV-CYBERMAN'
  AND "Event ID" IN ('4720', '4726', '4738')
ORDER BY starttime ASC
LAST 7 DAYS
```

`Administrator` created and deleted `SOC-Test`. The three intervening `4738` events list `Administrator` or `ANONYMOUS LOGON` as the subject. `Target Username` links all five records to the same account.

![Creation, three changes, and deletion of the SOC-Test domain account](screenshots/09-aql-ad-account-lifecycle-analysis.png)

### Kerberos Authentication

This search separated ticket-granting ticket requests (`4768`) from service-ticket requests (`4769`) at the domain controller.

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name', username AS 'Username', sourceip AS 'Source IP',
       destinationip AS 'Destination IP'
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINSRV-CYBERMAN'
  AND "Event ID" IN ('4768', '4769')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

The results included requests from both clients. The source and destination columns identified which endpoint contacted the domain controller.

![Kerberos ticket requests reported by WINSRV-CYBERMAN](screenshots/10-aql-kerberos-authentication-analysis.png)

### Kerberos Service Ticket Payload Analysis

Opening a `4769` result for `Wincyberman2@WINCYBERMAN.LOCAL` revealed the requested service, encryption type, and outcome.

| Field | Observed value |
|---|---|
| Source / destination IP | `192.168.1.24` / `192.168.1.10` |
| Service | `WINSRV-CYBERMAN$` |
| Ticket encryption type | `0x12` (AES256) |
| Session encryption type | `0x12` (AES256) |
| Failure code | `0x0` (success) |

The payload confirmed successful ticket issuance with AES-256.

![Service ticket request for WINSRV-CYBERMAN with success code 0x0](screenshots/11-kerberos-service-ticket-payload-analysis.png)

## 5. Endpoint Network Connection Analysis

### Sysmon Network Connections

The query paired event ID `3` with the Sysmon provider name to avoid mixing events from unrelated Windows providers.

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name', username AS 'Username', sourceip AS 'Source IP',
       destinationip AS 'Destination IP', destinationport AS 'Destination Port',
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE LOGSOURCENAME(logsourceid) LIKE 'WindowsAuthServer%'
  AND "Event ID" = '3'
  AND UTF8(payload) ILIKE '%Microsoft-Windows-Sysmon%'
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

Nine connection records targeted `192.168.1.100:443`. Eight came from Client 1 and one from Client 2. The data came from Sysmon on the endpoints.

![Nine Sysmon network records targeting the QRadar address on port 443](screenshots/12-aql-sysmon-network-connection-analysis.png)

### Network Connection Payload Analysis

Opening the Client 2 result identified the process that initiated the connection.

| Field | Observed value |
|---|---|
| Source | `192.168.1.24:63045` |
| Destination | `192.168.1.100:443` |
| Process | `powershell.exe` |
| Process ID | 6388 |
| Account | `Wincyberman2` |
| Protocol / initiated (payload) | TCP / true |

The Sysmon payload confirms that PowerShell initiated the TCP connection.

![PowerShell network event on Client 2 showing PID 6388 and TCP in the payload](screenshots/13-sysmon-network-connection-payload-analysis.png)

### Process and Network Event Correlation

Searching the payload for `6388` identifies candidate records on Client 2. Comparing `ProcessGuid` in the results confirms whether the same process generated both events.

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       QIDNAME(qid) AS 'Event Name', username AS 'Username',
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINCT-CYBERMAN2'
  AND "Event ID" IN ('1', '3')
  AND UTF8(payload) ILIKE '%Microsoft-Windows-Sysmon%'
  AND UTF8(payload) ILIKE '%6388%'
ORDER BY starttime ASC
LAST 7 DAYS
```

QRadar returned one `Process Create` record and one `Network connection detected` record for PowerShell on Client 2.

![Two Sysmon records containing 6388 on Client 2](screenshots/14-aql-process-network-correlation.png)

### Process Attribution via Sysmon Process GUID

Both Sysmon payloads contain `ProcessGuid` `{1eadac2a-5436-6b20-5f01-000000001700}`. This links the outbound connection to a specific PowerShell process on Client 2.

| Sysmon event | Evidence |
|---|---|
| 1 · Process Create | `explorer.exe` (PID `6928`) launched `powershell.exe` (PID `6388`) under `Wincyberman2`. |
| 3 · Network Connection | That PowerShell process initiated the [TCP connection](../01-Log-Collection/README.md#sysmon-collection-and-network-validation) to `192.168.1.100:443`. |

![Process creation record with the same Sysmon process GUID as the connection](screenshots/15-sysmon-process-network-correlation-details.png)

## 6. Authentication Pattern Analysis

### Failed Logon Aggregation by Account and Source

Grouping failed logons by username, source IP, and log source preserved the context of each failure.

```sql
SELECT username AS 'Username', sourceip AS 'Source IP',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       SUM(eventcount) AS 'Failed Attempts'
FROM events
WHERE LOGSOURCENAME(logsourceid) LIKE 'WindowsAuthServer%'
  AND "Event ID" = '4625'
GROUP BY username, sourceip, logsourceid
ORDER BY 'Failed Attempts' DESC
LAST 7 DAYS
```

| Username | Source IP | Log source | Failed attempts |
|---|---|---|---:|
| Wincyberman1 | 127.0.0.1 | WINCT-CYBERMAN1 | 1 |
| Wincyberman2 | 127.0.0.1 | WINCT-CYBERMAN2 | 2 |
| wincyberman1 | 192.168.1.24 | WINCT-CYBERMAN2 | 4 |

The seven failures split into three groups. Two rows used different capitalization for `Wincyberman1`. The normalized loopback address `127.0.0.1` appeared on both clients.

![Seven failures grouped by original username, source IP, and Windows log source](screenshots/16-aql-failed-logon-aggregation.png)

### Case-Normalized Failed Logon Threshold

Grouping by `LOWER(username)` combined capitalization variants. The `HAVING` clause retained accounts with at least three failures in seven days.

```sql
SELECT LOWER(username) AS 'Username',
       SUM(eventcount) AS 'Failed Attempts',
       UNIQUECOUNT(sourceip) AS 'Unique Source IPs',
       UNIQUECOUNT(logsourceid) AS 'Unique Log Sources'
FROM events
WHERE LOGSOURCENAME(logsourceid) LIKE 'WindowsAuthServer%'
  AND "Event ID" = '4625'
GROUP BY LOWER(username)
HAVING SUM(eventcount) >= 3
ORDER BY 'Failed Attempts' DESC
LAST 7 DAYS
```

The query grouped five attempts for `wincyberman1` across two IP values and two log sources. Because `127.0.0.1` refers to the local host, the log source identifies the endpoint. The [five-minute threshold test](../04-Security-Simulations-Validation/README.md#five-event-threshold) uses its own event window.

![One normalized username with five failures over seven days](screenshots/17-aql-failed-logon-threshold-analysis.png)

## References

- IBM QRadar · [AQL data retrieval functions](https://www.ibm.com/docs/en/qsip/7.6.0?topic=language-aql-data-retrieval-functions)
- Microsoft Learn · [4625 – Failed logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) · [4769 – Kerberos service ticket](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769) · [Sysmon process and network events](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Microsoft Learn · [4720 – Account creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720) · [4738 – Account change](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4738) · [4726 – Account deletion](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4726)

## Outcome

Eleven AQL searches established the fields used for authentication, process, and directory detections. The process GUID linked a PowerShell launch to a network connection, and the account records distinguished the administrator from the affected user.

**Next stage** · [03 – Detection Engineering](../03-Detection-Engineering/README.md)

[Back to project overview](../README.md)
