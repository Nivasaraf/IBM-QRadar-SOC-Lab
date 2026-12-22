# IBM QRadar SOC Analyst Home Lab

This lab follows three Windows security investigations from event collection to closure in IBM QRadar. WinCollect forwards logs from a domain controller and two Windows 11 clients. Seven Ariel Query Language (AQL) searches trace the offenses to Windows Security events and use Sysmon to verify process activity.

**Results** · All [five custom rules](04-Security-Simulations-Validation/README.md#1-validation-method) detected the planned activity. The three offenses were [closed as Non-Issue](06-Incident-Reporting-Final-Assessment/README.md) after the evidence was checked against the authorized simulations.

| QRadar offense | Key finding | Evidence and decision |
|---|---|---|
| #3 · Privileged group membership | A disabled test account was added to and removed from `Domain Admins`. | [Investigation](05-Offense-Triage-Incident-Investigation/README.md#2-offense-3--privileged-group-membership) · [Report](06-Incident-Reporting-Final-Assessment/reports/01-privileged-group-membership.md) |
| #1 · Success after failed logons | Local password failures and a Kerberos network logon to the domain controller originated from the same workstation. | [Investigation](05-Offense-Triage-Incident-Investigation/README.md#3-offense-1--successful-logon-after-multiple-failures) · [Report](06-Incident-Reporting-Final-Assessment/reports/02-authentication-investigation.md) |
| #2 · PowerShell execution | `Wincyberman1` ran the test command from a desktop session belonging to `Wincyberman2`. | [Investigation](05-Offense-Triage-Incident-Investigation/README.md#4-offense-2--suspicious-powershell-execution) · [Report](06-Incident-Reporting-Final-Assessment/reports/03-suspicious-powershell-execution.md) |

## What This Project Demonstrates

- **Telemetry onboarding** · WinCollect and GPO-based advanced audit policies on a domain controller and two endpoints, with Sysmon on both endpoints.
- **Field validation** · QRadar fields compared with raw Windows Security and Sysmon payloads before use in searches and rules.
- **AQL investigation** · Authentication, process, Active Directory, Kerberos, and network searches. Windows Security `4688` and Sysmon `1` correlated by host, command marker, process ID, and parent process ID. Sysmon process creation and network connection events linked by `ProcessGuid`.
- **Detection engineering** · Threshold, sequence, and AQL filter rules in the QRadar Custom Rules Engine (CRE), with offense indexing, response limits, and building block tuning.
- **Detection validation** · A positive test for each of the five rules, traced from the Windows event to the CRE event and the offense. A negative test confirmed that rule 05 did not match an addition to an unmonitored group. Each rule is mapped to MITRE ATT&CK.
- **Incident reporting** · Three case reports link the evidence to the closure decision and explain when similar activity would warrant escalation.

## Lab Architecture

```mermaid
flowchart LR
    subgraph AD["Wincyberman.local"]
        DC["WINSRV-CYBERMAN<br/>Domain controller<br/>192.168.1.10"]
        C1["WINCT-CYBERMAN1<br/>Windows 11 · Sysmon<br/>192.168.1.21"]
        C2["WINCT-CYBERMAN2<br/>Windows 11 · Sysmon<br/>192.168.1.24"]
    end

    subgraph QR["IBM QRadar CE 7.6.0 · 192.168.1.100"]
        COL["Event collection<br/>Syslog TCP/514"]
        LOG["Log Activity<br/>AQL searches"]
        CRE["Custom Rules Engine<br/>5 SOC Lab rules"]
        OFF["Offenses"]
    end

    DC -->|"WinCollect · Security, System, Application"| COL
    C1 -->|"WinCollect · Windows logs and Sysmon"| COL
    C2 -->|"WinCollect · Windows logs and Sysmon"| COL
    COL --> LOG
    COL --> CRE
    CRE --> OFF
```

| Component | Configuration |
|---|---|
| SIEM | IBM QRadar Community Edition 7.6.0 FP1, `192.168.1.100` |
| Domain controller | `WINSRV-CYBERMAN`, `192.168.1.10`, domain `Wincyberman.local` |
| Client 1 | Windows 11, `WINCT-CYBERMAN1`, `192.168.1.21` |
| Client 2 | Windows 11, `WINCT-CYBERMAN2`, `192.168.1.24` |
| Collection | Standalone IBM WinCollect 10.1.16 on each host, Syslog over TCP/514 |
| Windows channels | Security, System, and Application on all three hosts |
| Sysmon | Operational channel on both clients, shared [configuration](01-Log-Collection/config/sysmonconfig.xml) |
| Audit policies | `SOC-DC-AuditPolicy` and `SOC-Endpoint-AuditPolicy` |

## Lab Stages

| Stage | Scope | Status |
|---|---|---|
| [00 – Lab Baseline](00-Lab-Baseline/README.md) | Verify QRadar services, addressing, and TCP connectivity | ✅ Completed |
| [01 – Log Collection & Validation](01-Log-Collection/README.md) | Configure WinCollect, Sysmon, and audit policies. Verify events in QRadar | ✅ Completed |
| [02 – Event Analysis & AQL](02-Event-Analysis-AQL/README.md) | Investigate logons, process activity, AD changes, and network connections | ✅ Completed |
| [03 – Detection Engineering](03-Detection-Engineering/README.md) | Configure five rules, define triage steps, and map behaviors to MITRE ATT&CK | ✅ Completed |
| [04 – Security Simulations & Validation](04-Security-Simulations-Validation/README.md) | Verify rule matches, dispatched events, and offense attribution | ✅ Completed |
| [05 – Offense Triage & Incident Investigation](05-Offense-Triage-Incident-Investigation/README.md) | Prioritize three offenses and correlate Windows Security and Sysmon evidence | ✅ Completed |
| [06 – Incident Reporting & Final Assessment](06-Incident-Reporting-Final-Assessment/README.md) | Document the three closure decisions, escalation criteria, and recommended follow-up tests | ✅ Completed |

## Detection Summary

| Rule | Detects | Windows event | MITRE ATT&CK | Offense index | Validation |
|---|---|---|---|---|---|
| [01 · Multiple Failed Windows Logons](03-Detection-Engineering/README.md#multiple-failed-windows-logons) | Five failed logons for one username within five minutes | `4625` | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Username | [✅ Matched](04-Security-Simulations-Validation/README.md#multiple-failed-windows-logons) |
| [02 · Successful Logon After Multiple Failures](03-Detection-Engineering/README.md#successful-logon-after-multiple-failures) | An authentication success for the same username within five minutes after a rule 01 match | `4625` → `4624` | [T1110](https://attack.mitre.org/techniques/T1110/) | Username | [✅ Matched](04-Security-Simulations-Validation/README.md#successful-logon-after-multiple-failures) |
| [03 · Suspicious PowerShell Execution](03-Detection-Engineering/README.md#suspicious-powershell-execution) | PowerShell with encoded command or execution policy bypass arguments | `4688` | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Destination IP | [✅ Matched](04-Security-Simulations-Validation/README.md#suspicious-powershell-execution) |
| [04 · Domain User Account Creation](03-Detection-Engineering/README.md#domain-user-account-creation) | User account creation on the domain controller | `4720` | [T1136.002](https://attack.mitre.org/techniques/T1136/002/) | Username | [✅ Matched](04-Security-Simulations-Validation/README.md#domain-user-account-creation) |
| [05 · Privileged Group Membership Change](03-Detection-Engineering/README.md#privileged-group-membership-change) | Member additions to seven privileged groups | `4728` `4732` `4756` | [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | Username | [✅ Matched · negative test passed](04-Security-Simulations-Validation/README.md#privileged-group-membership-change) |

## Key Analyst Takeaways

| Takeaway | Evidence |
|---|---|
| **Confirm offense context at the event level.** The PowerShell offense associated `192.168.1.24` with `Wincyberman2`. Event `4688` identified `Wincyberman1` as the user who ran PowerShell. | [PowerShell validation](04-Security-Simulations-Validation/README.md#suspicious-powershell-execution) |
| **Check how QRadar groups events.** Rules 04 and 05 share the username index, so the account creation and the `Domain Admins` addition by `Administrator` were grouped into one offense. The index reflects the actor. `Target Username` in events `4720` and `4728` confirmed that both actions targeted `SOC-Lab-Test`. | [Administrator offense](04-Security-Simulations-Validation/README.md#privileged-group-membership-change) |
| **Coalescing affects event counts.** QRadar stored repeated failures as coalesced records, so verifying the five-event threshold required summing `eventcount` across the rows. | [Five-event threshold](04-Security-Simulations-Validation/README.md#five-event-threshold) |
| **Default tuning can filter relevant events.** The clients record local logons from `127.0.0.1`, an address in the scope of an IBM false positive building block. Excluding the two logon QIDs lets rules 01 and 02 evaluate these logons. | [Building block configuration](03-Detection-Engineering/README.md#authentication-building-block-configuration) |
| **Normalize usernames before counting.** AQL grouped `Wincyberman1` and `wincyberman1` separately. `LOWER(username)` combined them into one account. | [Case-normalized threshold](02-Event-Analysis-AQL/README.md#case-normalized-failed-logon-threshold) |
| **Use the process GUID for attribution.** In Stage 02, Sysmon process creation and network connection events shared one `ProcessGuid`, which tied an outbound connection to a specific PowerShell process. | [Process attribution](02-Event-Analysis-AQL/README.md#process-attribution-via-sysmon-process-guid) |
