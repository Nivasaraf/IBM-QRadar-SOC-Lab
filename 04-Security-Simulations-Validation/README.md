# 04 – Security Simulations & Validation

**Status** · ✅ Completed

## Objective

Trace each of the [five custom rules](../03-Detection-Engineering/README.md) from a controlled Windows event to a rule match, a dispatched Custom Rules Engine (CRE) event, and an offense. Verify the privileged group filter with two additions that use the same event ID and different group names.

## Environment

| Component | Configuration |
|---|---|
| SIEM | IBM QRadar Community Edition 7.6.0 FP1 |
| Client 2 | `WINCT-CYBERMAN2` · `192.168.1.24` |
| Domain controller | `WINSRV-CYBERMAN` · `192.168.1.10` |
| Event search | Log Activity → Advanced Search (AQL) |

## 1. Validation Method

Each AQL search uses `RULENAME(creEventList)` to display the rules that matched a Windows event. The `SOC Lab -` prefix identifies the custom rule in **Matched Rules**.

Each pair of offense screenshots shows two sections of the same page. The summary identifies the offense index. **Last 10 Events** and **Top 5 Annotations** show which rules contributed CRE events.

| Rule configuration | Windows event ID | Observed result | Offense index value |
|---|---|---|---|
| [01 · Failed logons](../03-Detection-Engineering/README.md#multiple-failed-windows-logons) | `4625` | [Five failed logons for one username triggered rule 01](#multiple-failed-windows-logons) | `Wincyberman2` |
| [02 · Success after failures](../03-Detection-Engineering/README.md#successful-logon-after-multiple-failures) | `4625` → `4624` | [A successful logon matched rule 02 for the same username](#successful-logon-after-multiple-failures) | `Wincyberman2` |
| [03 · PowerShell](../03-Detection-Engineering/README.md#suspicious-powershell-execution) | `4688` | [PowerShell matched the execution policy condition](#suspicious-powershell-execution) | `192.168.1.24` |
| [04 · Account creation](../03-Detection-Engineering/README.md#domain-user-account-creation) | `4720` | [Administrator created the disabled SOC-Lab-Test account](#domain-user-account-creation) | `Administrator` |
| [05 · Group membership](../03-Detection-Engineering/README.md#privileged-group-membership-change) | `4728` | [Only the Domain Admins addition matched](#privileged-group-membership-change) | `Administrator` |

## 2. Authentication Rules

### Multiple Failed Windows Logons

**Rule 01** · On Client 2, an incorrect password for `Wincyberman2` was entered manually five times. The search selects the failed logons by username and QID `5000475` (Windows Security `4625`).

<details>
<summary>Domain lockout policy check</summary>

```powershell
Get-ADDefaultDomainPasswordPolicy |
    Select-Object LockoutThreshold, LockoutDuration, LockoutObservationWindow

Get-ADFineGrainedPasswordPolicy -Filter * |
    Select-Object Name, Precedence, LockoutThreshold
```

The domain policy reported `LockoutThreshold = 0` with no fine-grained policies listed. The five-event threshold belongs to the QRadar rule.

</details>

#### Five-event threshold

With event coalescing enabled, each row can represent multiple Windows events. The search displays `Event Count` alongside **Matched Rules**.

<details>
<summary>AQL search</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       QIDNAME(qid) AS 'Event Name',
       username AS 'Username',
       eventcount AS 'Event Count',
       RULENAME(creEventList) AS 'Matched Rules'
FROM events
WHERE qid = 5000475
  AND username ILIKE 'Wincyberman2'
ORDER BY starttime DESC
LAST 5 MINUTES
```

</details>

**Result** · The `Event Count` values total **five failed logons** for `Wincyberman2`. The coalesced record lists `SOC Lab - Multiple Failed Windows Logons` under **Matched Rules**.

![Five failed logons for Wincyberman2 with the rule 01 match on the coalesced event](screenshots/01-brute-force-positive-test-events.png)

**Dispatched event** · In **Log Activity**, `CRE Name (custom)` identifies rule 01. The CRE event carries the same username and has QID `67500128` in this lab.

![Dispatched event showing the rule name, username, QID and Custom Rule Engine source](screenshots/02-brute-force-dispatched-event.png)

**Offense** · QRadar indexed the offense by `Wincyberman2`. The CRE event and annotation identify rule 01 as the source of the alert.

![Offense 1, upper section showing the username and Windows and CRE sources](screenshots/03-brute-force-offense-summary.png)

![Offense 1, lower section showing the dispatched event and rule 01 annotation](screenshots/03.1-brute-force-offense-events-and-annotations.png)

### Successful Logon After Multiple Failures

**Rule 02** · In a separate run on Client 2, an incorrect password for `Wincyberman2` was again entered manually five times. The search selects failed and successful logons for `Wincyberman2` across Client 2 and the domain controller.

<details>
<summary>AQL search</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       qid AS 'QID',
       QIDNAME(qid) AS 'Event Name',
       username AS 'Username',
       eventcount AS 'Event Count',
       RULENAME(creEventList) AS 'Matched Rules'
FROM events
WHERE qid IN (5000475, 5000830)
  AND username ILIKE 'Wincyberman2'
ORDER BY starttime ASC
LAST 5 MINUTES
```

</details>

**Result** · The `4625` events from `WINCT-CYBERMAN2` met the rule 01 threshold. The two `4624` records from Client 2 share the timestamp of the failures and did not match rule 02. `SOC Lab - Successful Logon After Multiple Failures` matched the `4624` records that `WINSRV-CYBERMAN` reported for `Wincyberman2`.

![Client 2 logon failures and a domain controller success with matches for rules 01 and 02](screenshots/04-successful-logon-after-failures-correlation.png)

**Offense** · QRadar grouped both detections under `Wincyberman2`. The offense description shows the sequence, and the two CRE annotations identify rules 01 and 02. The offense remained open from the rule 01 test and also contains the earlier failed logon events for `Wincyberman2`.

![Username offense, upper section showing a successful logon after multiple failures](screenshots/05-successful-logon-after-failures-offense-validation.png)

![Same username offense, lower section showing CRE events and annotations for rules 01 and 02](screenshots/05.1-successful-logon-after-failures-offense-validation.png)

## 3. Process Execution Rule

### Suspicious PowerShell Execution

**Rule 03** · On Client 2, `Wincyberman1` launched PowerShell to print a test marker. The `-ExecutionPolicy Bypass` argument satisfied the detection condition. The marker identifies the process in the AQL search.

```powershell
powershell.exe -ExecutionPolicy Bypass -Command "Write-Output 'SOC-LAB-POWERSHELL-TEST'"
```

<details>
<summary>AQL search</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       qid AS 'QID',
       username AS 'Username',
       "Process Name",
       RULENAME(creEventList) AS 'Matched Rules',
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE qid = 5000862
  AND UTF8(payload) ILIKE '%SOC-LAB-POWERSHELL-TEST%'
ORDER BY starttime DESC
LAST 5 MINUTES
```

</details>

**Result** · Event `4688` identifies `powershell.exe` running under `Wincyberman1`. **Matched Rules** lists `SOC Lab - Suspicious PowerShell Execution`.

![Client 2 process creation event showing the PowerShell process, user, and rule 03 match](screenshots/06-suspicious-powershell-execution-rule-match.png)

**Offense** · QRadar indexed the offense by destination IP `192.168.1.24`. The offense source summary lists `Wincyberman2` for this address, while **Top 5 Users** shows `Wincyberman1`, the account in event `4688`. The CRE annotation names rule 03.

![PowerShell offense, upper section showing Client 2 as the index and Wincyberman1 under Top 5 Users](screenshots/07-suspicious-powershell-execution-offense-validation.png)

![Same PowerShell offense, lower section showing the CRE event and its rule 03 annotation](screenshots/07.1-suspicious-powershell-execution-offense-validation.png)

## 4. Active Directory Rules

### Domain User Account Creation

**Rule 04** · On `WINSRV-CYBERMAN`, `Administrator` created `SOC-Lab-Test` with sign-in disabled. The account remained disabled for both membership tests.

```powershell
New-ADUser -Name "SOC-Lab-Test" `
    -SamAccountName "SOC-Lab-Test" `
    -Path "OU=WinSrvUsers,DC=Wincyberman,DC=local" `
    -Enabled $false

Get-ADUser -Identity "SOC-Lab-Test" -Properties Enabled, MemberOf |
    Select-Object Name, Enabled, MemberOf
```

The account check returned `Enabled = False` and an empty `MemberOf` list. The AQL search kept the creator and the new account in separate columns.

<details>
<summary>AQL search</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       qid AS 'QID',
       username AS 'Username',
       "Target Username",
       RULENAME(creEventList) AS 'Matched Rules'
FROM events
WHERE qid = 5000892
  AND LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINSRV-CYBERMAN'
ORDER BY starttime DESC
LAST 5 MINUTES
```

</details>

**Result** · Event `4720` identifies `Administrator` as `Username` and `SOC-Lab-Test` as `Target Username`. **Matched Rules** lists `SOC Lab - Domain User Account Creation`.

![Domain controller event 4720 showing the creator, new account, and rule 04 match](screenshots/08-domain-user-account-creation-rule-match.png)

**Offense** · The summary uses the creator, `Administrator`, as the index. The lower section shows the account creation event dispatched by rule 04.

![Account creation offense, upper section indexed by Administrator](screenshots/09-domain-user-account-creation-offense-validation.png)

![Same account creation offense, lower section showing the CRE event and rule 04 annotation](screenshots/09.1-domain-user-account-creation-offense-validation.png)

The account was deleted after the [rule 05 test](#privileged-group-membership-change).

### Privileged Group Membership Change

**Rule 05** · Both additions involved `Administrator`, `SOC-Lab-Test`, and the same domain controller. Both generated event `4728` (QID `5000899`). The [group-name condition](../03-Detection-Engineering/README.md#privileged-group-membership-change) determined which addition matched.

#### Standard group

The administrator created a global security group outside the monitored list and added the test account.

```powershell
New-ADGroup -Name "SOC-Lab-Standard" `
    -SamAccountName "SOC-Lab-Standard" `
    -GroupScope Global `
    -GroupCategory Security `
    -Path "OU=WincybermanGroups,DC=Wincyberman,DC=local" `
    -ErrorAction Stop

Add-ADGroupMember -Identity "SOC-Lab-Standard" -Members "SOC-Lab-Test" -ErrorAction Stop
```

<details>
<summary>AQL search</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       qid AS 'QID',
       username AS 'Username',
       "Target Username",
       "Group Name",
       RULENAME(creEventList) AS 'Matched Rules'
FROM events
WHERE qid = 5000899
  AND "Group Name" ILIKE 'SOC-Lab-Standard'
  AND LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINSRV-CYBERMAN'
ORDER BY starttime DESC
LAST 5 MINUTES
```

</details>

**Result** · The `SOC-Lab-Standard` event lists IBM building blocks such as `BB:CategoryDefinition: Superuser Accounts` under **Matched Rules**. Rule 05 correctly excluded this group.

![Event 4728 for the standard group showing IBM building blocks and no rule 05 match](screenshots/10-privileged-group-membership-negative-test.png)

#### Monitored group

The administrator temporarily added the same disabled account to `Domain Admins` using `Add-ADGroupMember`.

<details>
<summary>AQL search</summary>

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS 'Time',
       LOGSOURCENAME(logsourceid) AS 'Log Source',
       "Event ID",
       qid AS 'QID',
       username AS 'Username',
       "Target Username",
       "Group Name",
       RULENAME(creEventList) AS 'Matched Rules'
FROM events
WHERE qid = 5000899
  AND "Group Name" ILIKE 'Domain Admins'
  AND LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINSRV-CYBERMAN'
ORDER BY starttime DESC
LAST 5 MINUTES
```

</details>

**Result** · For `Domain Admins`, **Matched Rules** lists `SOC Lab - Privileged Group Membership Change` alongside the IBM building blocks. Only the monitored group addition matched rule 05.

![Event 4728 for Domain Admins showing the same actor and target with a rule 05 match](screenshots/11-privileged-group-membership-rule-match.png)

**Offense** · Rules 04 and 05 share the username index, so QRadar grouped their CRE events under the actor, `Administrator`. The index does not identify the affected account. `Target Username` in events `4720` and `4728` identifies `SOC-Lab-Test` as the target of both actions.

![Administrator offense, upper section showing the User Account Added and Group Member Added categories](screenshots/12-privileged-group-membership-offense-validation.png)

![Same Administrator offense, lower section showing the dispatched events and annotations for rules 04 and 05](screenshots/12.1-privileged-group-membership-offense-validation.png)

After the test, `SOC-Lab-Test` was removed from `Domain Admins`, and the account and the `SOC-Lab-Standard` group were deleted. A directory search confirmed that no test objects remained.

## References

- IBM QRadar · [AQL data retrieval functions](https://www.ibm.com/docs/en/qsip/7.6.0?topic=language-aql-data-retrieval-functions) · [Event coalescing](https://www.ibm.com/docs/en/SS42VS_latest/pdf/b_qradar_system_notifications.pdf#page=19) · [Offense indexing](https://www.ibm.com/docs/en/qsip/7.6.0?topic=management-offense-indexing)
- Microsoft Learn · [Domain lockout policy](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addefaultdomainpasswordpolicy) · [New-ADUser](https://learn.microsoft.com/en-us/powershell/module/activedirectory/new-aduser) · [Security group auditing](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management)
- MITRE ATT&CK · [Techniques, detection strategies, and coverage by rule](../03-Detection-Engineering/README.md#mitre-attck-mapping)

## Outcome

All five rules matched the intended activity and contributed CRE events to offenses. The captures show three index values. The authentication rules share `Wincyberman2`, the directory rules share `Administrator`, and the PowerShell rule uses `192.168.1.24`.

**Next stage** · [05 – Offense Triage & Incident Investigation](../05-Offense-Triage-Incident-Investigation/README.md)

[Back to project overview](../README.md)
