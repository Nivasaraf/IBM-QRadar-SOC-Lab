# 06 – Incident Reporting & Final Assessment

**Status** · ✅ Completed

## Executive Summary

Five custom rules matched the authorized simulations on 20 Dec 2026. QRadar grouped the detections into three offenses. On 22 Dec, the analyst documented the findings and closed all three as **Non-Issue**. None required escalation.

The reports follow the [Stage 05 triage order](../05-Offense-Triage-Incident-Investigation/README.md#1-offense-triage--prioritization). Offense #3 had the lowest QRadar magnitude. It came first because a change to `Domain Admins` could affect the entire domain.

| Incident report | Rules | Initial risk | Basis for closure |
|---|---|---|---|
| [#3 · Privileged group membership](reports/01-privileged-group-membership.md) | 04 and 05 | High | `Administrator` removed `SOC-Lab-Test` from `Domain Admins`. The disabled account showed no sign-in activity in the search window. |
| [#1 · Success after failed logons](reports/02-authentication-investigation.md) | 01 and 02 | Medium | Client 2 recorded the local failures for `Wincyberman2` and was the source of the successful Kerberos network logon. |
| [#2 · PowerShell execution](reports/03-suspicious-powershell-execution.md) | 03 | Medium | Windows Security and Sysmon identified `Wincyberman1` as the execution account and recorded the planned test command. |

**Initial risk** reflects the analyst’s assessment before investigation. **Benign True Positive** means the rule correctly identified authorized activity. QRadar recorded the closing reason as **Non-Issue**.

## 1. Closure Verification

Each report includes the saved analyst and closure notes. The [original offense list](../05-Offense-Triage-Incident-Investigation/screenshots/01-offense-list-prioritization.png) and the final view below show the same three IDs and event totals. The closed status appears beside each ID.

![QRadar showing the closed status for offenses 1, 2 and 3 with 15, 1 and 2 events respectively](screenshots/04-closed-offenses-overview.png)

## 2. Final Assessment

**Detection coverage** · The [group membership test](../04-Security-Simulations-Validation/README.md#privileged-group-membership-change) used the same administrator and member for both additions. Both generated event `4728`. Only the `Domain Admins` addition matched rule 05, confirming that the group filter excluded `SOC-Lab-Standard`.

**Attribution** · The [seven AQL searches](../05-Offense-Triage-Incident-Investigation/README.md) identified the affected group member, the source of the successful logon and the PowerShell execution account. Offenses #1 and #2 shared Client 2. Attributing both to `Wincyberman2` based on the workstation alone would have obscured the use of `Wincyberman1` credentials.

**Limits** · The [ATT&CK mappings](../03-Detection-Engineering/README.md#mitre-attck-mapping) describe detection coverage. Rule 03 matched the execution policy argument. Rule 05 matched a global group addition. The tests did not validate the encoded command condition, other group scopes or production false-positive rates.

### Proposed follow-up tests

| Priority | Limitation | Proposed test and success criterion |
|---|---|---|
| 1 · Privileged access | Rules 04 and 05 group actions by administrator. One administrator can change several accounts. | Create two disabled test accounts and add only one to the monitored group. Compare the [new account SID](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720) in `4720` with the member SID in `4728` if both reach QRadar. Only the added account should match. |
| 2 · Authentication | Rule 02 correlates by username across hosts. A success can come from a different workstation. | Repeat the test with failures on Client 2 and a success from Client 1. Verify that the log sources and network addresses distinguish this sequence from the original single-workstation test. |
| 3 · PowerShell | The [Sysmon filters](../01-Log-Collection/config/sysmonconfig.xml) cover selected processes. A launch record alone provides limited visibility into script content. | Pilot [Windows PowerShell script block logging](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging?view=powershell-5.1) on Client 2 with restricted log access. Verify that event `4104` reaches QRadar with the test marker and measure the added event volume. |

## References

- IBM · [QRadar SIEM rules and offenses](https://www.ibm.com/docs/en/qsip/7.6.0?topic=phase-qradar-rules-offenses) · [Offense indexing](https://www.ibm.com/docs/en/qradar-on-cloud?topic=management-offense-indexing) and [closing offenses](https://www.ibm.com/docs/en/qradar-on-cloud?topic=actions-closing-offenses)
- NIST SP 800-61 Rev. 3 · [Incident response recommendations](https://csrc.nist.gov/pubs/sp/800/61/r3/final) · Triage, prioritization and escalation (`RS.MA-02` through `RS.MA-04`) and recording investigative actions (`RS.AN-06`)

[Previous stage · Offense Triage & Incident Investigation](../05-Offense-Triage-Incident-Investigation/README.md) · [Back to project overview](../README.md)
