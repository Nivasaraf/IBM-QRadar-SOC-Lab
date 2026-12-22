# 03 – Detection Engineering

**Status** · ✅ Completed

## Objective

Define five QRadar event rules for Windows authentication, PowerShell execution, and Active Directory changes, with the expected false positives and first triage steps for each. The [event analysis](../02-Event-Analysis-AQL/README.md) establishes the input fields. The [validation results](../04-Security-Simulations-Validation/README.md#1-validation-method) connect each rule to its source events and offense.

## Environment

| Component | Configuration |
|---|---|
| SIEM | IBM QRadar Community Edition 7.6.0 FP1 |
| Rule engine | Custom Rules Engine (CRE), local event rules |
| Input | Windows Security events forwarded by WinCollect |
| Domain controller | `WindowsAuthServer @ WINSRV-CYBERMAN` |
| Configuration | Offenses → Rules → Actions → New Event Rule |
| Event lookup | Log Activity → Advanced Search (AQL) |

## 1. Rule Configuration

All five `SOC Lab -` rules use **Local** processing. In the **Rule Test Stack Editor**, rules 01 and 03–05 select Windows events by QRadar event identifier (QID). Rule 02 links a successful authentication to a preceding match of rule 01 for the same username.

Each rule uses **Dispatch New Event** with the rule name as the event name, credibility `5`, and relevance `5`. QRadar can group events with the same offense index and value in one open offense. The response limiter controls how often a matching rule dispatches an event.

| Rule | Dispatched event category | Event severity | Offense index | Response limit |
|---|---|---:|---|---|
| [01 · Failed logons](#multiple-failed-windows-logons) | Authentication / User Login Failure | 5 | Username | Once per 5 min per username |
| [02 · Success after failures](#successful-logon-after-multiple-failures) | Authentication / User Login Success | 7 | Username | Once per 5 min per username |
| [03 · PowerShell](#suspicious-powershell-execution) | System / Process Creation Success | 6 | Destination IP | Once per 5 min per destination IP |
| [04 · Account creation](#domain-user-account-creation) | Authentication / User Account Added | 4 | Username | None |
| [05 · Group membership](#privileged-group-membership-change) | Authentication / Group Member Added | 7 | Username | None |

## 2. Authentication Rules

### Multiple Failed Windows Logons

**Rule 01** · `SOC Lab - Multiple Failed Windows Logons` · [Validation](../04-Security-Simulations-Validation/README.md#multiple-failed-windows-logons)

**Condition** · At least five [Windows Security 4625](../02-Event-Analysis-AQL/README.md#failed-logon-payload-analysis) events (QID `5000475`) with the same `Username` within five minutes.

**Rationale** · Grouping by username captures repeated attempts against one account across source IPs. The counter uses the QRadar `Username` field directly. The [historical AQL analysis](../02-Event-Analysis-AQL/README.md#case-normalized-failed-logon-threshold) groups case variants with `LOWER(username)`.

**False positives** · Mistyped passwords, and stale credentials saved in services, scheduled tasks, or mapped drives after a password change.

**Triage** · Review the logon type, source host, and failure substatus. Check for a later success for the same account ([rule 02](#successful-logon-after-multiple-failures)).

![Rule 01 summary showing QID 5000475 and five failures for the same username in five minutes](screenshots/01-multiple-failed-logons-rule-summary.png)

### Authentication Building Block Configuration

**01.1 · Shared configuration for rules 01 and 02**

[Client 2](../01-Log-Collection/README.md#windows-security-event-id-4624--successful-logon) reports local logons from `127.0.0.1`. To prevent QRadar's [false positive rule chain](https://www.ibm.com/docs/en/SS42VS_latest/pdf/b_qradar_tuning_guide.pdf#page=28) from filtering these logons, the lab configuration excludes both logon QIDs from the [IBM building block](https://www.ibm.com/docs/en/qradar-common?topic=extensions-baseline-maintenance) `BB:FalsePositive: Windows AD Source Authentication Events`.

**QRadar path** · Offenses → Rules → Display → Building Blocks

| Setting | Lab configuration |
|---|---|
| Scope | Microsoft Windows Security Event Log · Authentication · source IP in `127.0.0.0/8` |
| Logon QIDs in the **AND NOT** list | `5000475` (4625, failed logon) and `5000830` (4624, successful logon) |
| Effect | Rule 01 can count failed logons. Rule 02 can correlate a subsequent success for the same username. |

The exception applies to matching loopback logons across the lab.

![IBM false positive building block with both Windows logon QIDs in the AND NOT list](screenshots/01.1-windows-ad-authentication-false-positive-tuning.png)

### Successful Logon After Multiple Failures

**Rule 02** · `SOC Lab - Successful Logon After Multiple Failures` · [Validation](../04-Security-Simulations-Validation/README.md#successful-logon-after-multiple-failures)

**Condition** · After `SOC Lab - Multiple Failed Windows Logons` matches, at least one event must match `BB:CategoryDefinition: Authentication Success` for the same `Username` within five minutes.

**Rationale** · A successful logon following repeated failures merits higher priority. `Username` links activity across hosts, while the building block defines which successes qualify. In this lab, the domain controller reported the qualifying event as Windows Security `4624` (QID `5000830`).

**False positives** · Users who mistype a password several times before signing in. Domain controller logons for the same user can also satisfy the success condition.

**Triage** · A match shows a success after failures for the same username, not a confirmed compromise. Compare the success with the failures by host, logon type, source network address, workstation name, and authentication package, and review earlier activity for the account. Escalate an unexplained or suspicious success according to incident response procedures.

![Rule 02 summary showing the preceding rule, username match, and five-minute success window](screenshots/02-successful-logon-after-failures-rule-summary.png)

## 3. Process Execution Rule

### Suspicious PowerShell Execution

**Rule 03** · `SOC Lab - Suspicious PowerShell Execution` · [Validation](../04-Security-Simulations-Validation/README.md#suspicious-powershell-execution)

**Condition** · [Windows Security 4688](../02-Event-Analysis-AQL/README.md#windows-process-creation-payload-analysis) (QID `5000862`) with the following **AQL filter**.

```sql
"Process Name" ILIKE 'powershell.exe'
AND (
    UTF8(payload) ILIKE '%-EncodedCommand%'
    OR UTF8(payload) ILIKE '%-enc %'
    OR UTF8(payload) ILIKE '%-ExecutionPolicy Bypass%'
)
```

**Rationale** · `Process Name` limits the rule to `powershell.exe`. The filter searches the full `4688` payload for the listed argument patterns.

**False positives** · Administrative scripts, software deployment tools, and management agents that start PowerShell with the same arguments.

**Triage** · Review the full command line and decode any `-EncodedCommand` value. Check the parent process and the user. On the clients, the [Sysmon process GUID](../02-Event-Analysis-AQL/README.md#process-attribution-via-sysmon-process-guid) links the process to its network connections.

![Rule 03 summary with the PowerShell AQL condition and response limit by destination IP](screenshots/03-suspicious-powershell-execution-rule-summary.png)

## 4. Active Directory Rules

### Domain User Account Creation

**Rule 04** · `SOC Lab - Domain User Account Creation` · [Validation](../04-Security-Simulations-Validation/README.md#domain-user-account-creation)

**Condition** · Windows Security `4720` (QID `5000892`) from `WindowsAuthServer @ WINSRV-CYBERMAN`.

**Rationale** · Restricting the log source to the domain controller isolates domain account creation. The [account creation event](../01-Log-Collection/README.md#active-directory-account-management) identifies the creator in `Username` and the new account in `Target Username`. Indexing by creator groups related actions by that administrator.

**False positives** · Accounts created by IT staff or by provisioning processes.

**Triage** · Confirm that the creator is authorized and that an approved request exists. Check whether the new account is enabled and which groups it joined ([rule 05](#privileged-group-membership-change)).

![Rule 04 summary restricting account creation to WINSRV-CYBERMAN](screenshots/04-domain-user-account-creation-rule-summary.png)

### Group Membership Event Mapping

Adding `Wincyberman2` to one ordinary security group of each scope established the three QIDs for rule 05.

<details>
<summary>PowerShell for the three group scopes on WINSRV-CYBERMAN</summary>

This example targets the `WincybermanGroups` organizational unit and skips existing group names.

```powershell
Import-Module ActiveDirectory

$user = Get-ADUser -Identity "Wincyberman2" -ErrorAction Stop
$path = "OU=WincybermanGroups,DC=Wincyberman,DC=local"

$groups = @{
    "SOC-Lab-Global"      = "Global"
    "SOC-Lab-DomainLocal" = "DomainLocal"
    "SOC-Lab-Universal"   = "Universal"
}

foreach ($name in $groups.Keys) {
    if (Get-ADGroup -Filter "SamAccountName -eq '$name'") {
        Write-Warning "$name already exists - skipped"
        continue
    }

    $group = New-ADGroup -Name $name `
        -SamAccountName $name `
        -GroupScope $groups[$name] `
        -GroupCategory Security `
        -Path $path `
        -PassThru -ErrorAction Stop

    Add-ADGroupMember -Identity $group `
        -Members $user -ErrorAction Stop
}
```

</details>

The AQL search maps each Windows event ID to the QID reported by the domain controller's log source.

```sql
SELECT "Event ID",
       qid AS 'QID',
       QIDNAME(qid) AS 'Event Name',
       username AS 'Username',
       UTF8(payload) AS 'Raw Payload'
FROM events
WHERE LOGSOURCENAME(logsourceid) = 'WindowsAuthServer @ WINSRV-CYBERMAN'
  AND "Event ID" IN ('4728', '4732', '4756')
ORDER BY starttime DESC
LAST 30 MINUTES
```

| Test group | Scope | Windows event ID | QRadar QID |
|---|---|---:|---:|
| `SOC-Lab-Global` | Global | 4728 | 5000899 |
| `SOC-Lab-DomainLocal` | Domain local | 4732 | 5000903 |
| `SOC-Lab-Universal` | Universal | 4756 | 5000926 |

The `4728` record identifies `Administrator` as the actor, `Wincyberman2` as the member, and `SOC-Lab-Global` as the group. The `Group Name` property distinguishes ordinary additions from additions to monitored groups.

![AQL results showing the three group membership event IDs and their QRadar QIDs](screenshots/05-ad-group-membership-event-validation.png)

The three test groups were deleted after testing.

### Privileged Group Membership Change

**Rule 05** · `SOC Lab - Privileged Group Membership Change` · [Validation](../04-Security-Simulations-Validation/README.md#privileged-group-membership-change)

**Condition** · A member addition with QID `5000899`, `5000903`, or `5000926` from `WindowsAuthServer @ WINSRV-CYBERMAN` must also satisfy the **AQL filter** below.

```sql
LOWER("Group Name") IN (
    'domain admins',
    'enterprise admins',
    'schema admins',
    'administrators',
    'account operators',
    'server operators',
    'backup operators'
)
```

**Rationale** · The three QIDs cover additions across group scopes. `LOWER("Group Name")` limits matches to seven English group names regardless of case. The validation compares two global groups (event `4728`).

**False positives** · Approved administrative changes to privileged groups.

**Triage** · Verify the change against an approved request. Check whether the member account was recently created ([rule 04](#domain-user-account-creation)) and review its activity after the addition. Escalate any unapproved addition immediately.

![Rule 05 summary showing three addition QIDs, the domain controller, and seven monitored groups](screenshots/06-privileged-group-membership-change-rule-summary.png)

## 5. Saved Rules

**Offenses → Rules** lists five `SOC Lab -` event rules with `Origin = User`, `Enabled = True`, and `Response = Dispatch New Event`.

![Five enabled user-defined event rules and their configured responses](screenshots/07-custom-detection-rules-overview.png)

## MITRE ATT&CK Mapping

Each mapping identifies the behavior the rule covers within the corresponding ATT&CK analytic. QIDs reflect the event mappings observed in QRadar. Thresholds and responses are lab settings.

| Rule | ATT&CK technique | Detection strategy and Windows analytic | Coverage in this lab |
|---|---|---|---|
| 01 | [T1110.001 · Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | [DET0551](https://attack.mitre.org/detectionstrategies/DET0551/) · AN1521 | Repeated failures for one username from any source IP. |
| 02 | [T1110 · Brute Force](https://attack.mitre.org/techniques/T1110/) | [DET0463](https://attack.mitre.org/detectionstrategies/DET0463/) · AN1275 | Success after repeated failures. [T1078 · Valid Accounts](https://attack.mitre.org/techniques/T1078/) is a follow-up hypothesis if misuse is suspected. |
| 03 | [T1059.001 · PowerShell](https://attack.mitre.org/techniques/T1059/001/) | [DET0455](https://attack.mitre.org/detectionstrategies/DET0455/) · AN1252 | Selected command-line patterns in Security 4688. |
| 04 | [T1136.002 · Domain Account](https://attack.mitre.org/techniques/T1136/002/) | [DET0003](https://attack.mitre.org/detectionstrategies/DET0003/) · AN0006 | Account creation on the domain controller. |
| 05 | [T1098.007 · Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) | [DET0310 · Suspicious Addition to Local or Domain Groups](https://attack.mitre.org/detectionstrategies/DET0310/) · AN0865 | Member additions to the seven monitored groups. |

## References

- IBM QRadar · [Rules and offenses](https://www.ibm.com/docs/en/qsip/7.6.0?topic=phase-qradar-rules-offenses) · [Creating a custom rule](https://www.ibm.com/docs/en/SS42VS_latest/pdf/b_qradar_users_guide.pdf#page=203) · [Response limiter behavior](https://www.ibm.com/support/pages/node/719333) · [Offense indexing](https://www.ibm.com/docs/en/qsip/7.6.0?topic=management-offense-indexing)
- Microsoft Learn · [4625 – Failed logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625) · [4624 – Successful logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [4688 – Process creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- Microsoft Learn · [4720 – Account creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720) · [Security group management events](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management)
- Microsoft Active Directory · [New-ADGroup](https://learn.microsoft.com/en-us/powershell/module/activedirectory/new-adgroup) · [Add-ADGroupMember](https://learn.microsoft.com/en-us/powershell/module/activedirectory/add-adgroupmember)

## Outcome

QRadar lists five enabled custom rules. Four index offenses by username and one by destination IP. Each rule documents its expected false positives and first triage steps. [Stage 04](../04-Security-Simulations-Validation/README.md#1-validation-method) shows the observed results for each index.

**Next stage** · [04 – Security Simulations & Validation](../04-Security-Simulations-Validation/README.md)

[Back to project overview](../README.md)
