# Offense #1 · Successful Logon After Multiple Failures

**Closed · Non-Issue** · 22 Dec 2026 · No escalation required

The selected logon failures for `Wincyberman2` were consistent with incorrect passwords entered on Client 2. The Kerberos network logon that matched rule 02 originated from the same workstation and reached the domain controller. The sequence matched the [authorized authentication test](../../04-Security-Simulations-Validation/README.md#successful-logon-after-multiple-failures). It does not establish account compromise.

| Case detail | Finding |
|---|---|
| Initial risk | **Medium** · A successful logon after repeated failures could indicate account misuse. |
| Scope | 20 Dec 2026 · `WINCT-CYBERMAN2` (`192.168.1.24`) and `WINSRV-CYBERMAN` (`192.168.1.10`) |
| QRadar index | Username · `Wincyberman2` |
| Detections | [01 · Multiple Failed Windows Logons](../../03-Detection-Engineering/README.md#multiple-failed-windows-logons) and [02 · Successful Logon After Multiple Failures](../../03-Detection-Engineering/README.md#successful-logon-after-multiple-failures) |
| ATT&CK coverage | [T1110.001 · Password Guessing](https://attack.mitre.org/techniques/T1110/001/) and [T1110 · Brute Force](https://attack.mitre.org/techniques/T1110/) |

## Which logon matched rule 02?

Rule 02 correlates by username. Establishing that the failures and the success came from the same workstation required checking the [logon types and addresses](../../05-Offense-Triage-Incident-Investigation/screenshots/07-user-authentication-activity-analysis.png) at the QRadar timestamps selected from Stage 04.

| Evidence | Interpretation |
|---|---|
| [4625 · Interactive, type 2](../../05-Offense-Triage-Incident-Investigation/screenshots/09-failed-logon-event-details.png) | Client 2 logged local attempts from `127.0.0.1`. All 11 retained failure records showed substatus `0xC000006A`, indicating an incorrect password. |
| [4624 · Unlock and cached interactive](../../04-Security-Simulations-Validation/screenshots/04-successful-logon-after-failures-correlation.png) | The type 7 and type 11 successes on Client 2 did not match rule 02. |
| [4624 · Network, type 3](../../05-Offense-Triage-Incident-Investigation/screenshots/08-successful-network-logon-event-details.png) | Domain controller record `72644` identified Kerberos, source `192.168.1.24` and the rule 02 match. |

**Counting attempts** · The [three groups of failures](../../05-Offense-Triage-Incident-Investigation/screenshots/10-failed-logon-pattern-analysis.png) contained 5, 3 and 5 attempts. Two rows had an `Event Count` of 2, giving **13 failures across 11 rows**. QRadar [coalescing](https://www.ibm.com/docs/en/qradar-on-cloud?topic=problems-events-faq) retains one full payload per group of coalesced events. The [offense total of 15](../../04-Security-Simulations-Validation/screenshots/05-successful-logon-after-failures-offense-validation.png) comprises 11 Client 2 records and four Custom Rules Engine events.

## Assessment and response

**Benign True Positive** · The controlled attempts met the threshold and the domain controller recorded the qualifying success. The shared workstation supports the test scenario. The records alone cannot establish who entered each password.

**Escalation criteria** · Escalate if the user denies the activity, the source is unexpected or the account accesses an unusual resource. Preserve the source and destination records and review subsequent activity under the successful logon ID on the domain controller.

[Investigation and AQL 03–04](../../05-Offense-Triage-Incident-Investigation/README.md#3-offense-1--successful-logon-after-multiple-failures) · [Microsoft · Logon types](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [Failure codes](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)

## QRadar closure

![Offense 1 closed as Non-Issue with the analyst note tracing local failures and the Kerberos logon to Client 2](../screenshots/02-authentication-offense-closure.png)

[All reports and final assessment](../README.md) · [Project overview](../../README.md)
