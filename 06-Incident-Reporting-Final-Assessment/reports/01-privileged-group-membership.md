# Offense #3 · Privileged Group Membership

**Closed · Non-Issue** · 22 Dec 2026 · No escalation required

`Administrator` temporarily added the newly created, disabled account `SOC-Lab-Test` to `Domain Admins` on `WINSRV-CYBERMAN`. The administrator then removed it. The changes matched the authorized [group membership test](../../04-Security-Simulations-Validation/README.md#privileged-group-membership-change). The reviewed records showed no account enablement or authentication.

| Case detail | Finding |
|---|---|
| Initial risk | **High** · Enabling the new account while it held membership could have granted domain-wide administrative access. |
| Scope | 20 Dec 2026 · `WINSRV-CYBERMAN` (`192.168.1.10`) · `Wincyberman.local` |
| QRadar index | Username · `Administrator`, the account that performed the changes |
| Detections | [04 · Domain User Account Creation](../../03-Detection-Engineering/README.md#domain-user-account-creation) and [05 · Privileged Group Membership Change](../../03-Detection-Engineering/README.md#privileged-group-membership-change) |
| ATT&CK coverage | [T1136.002 · Domain Account](https://attack.mitre.org/techniques/T1136/002/) and [T1098.007 · Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) |

## Which account joined Domain Admins?

The [administrator timeline](../../05-Offense-Triage-Incident-Investigation/screenshots/02-administrator-timeline-aql.png) shows two additions of the same member. Only the addition to `Domain Admins` matched rule 05. The addition to `SOC-Lab-Standard` served as the negative test.

QRadar displayed the same start time for the privileged addition and removal. The domain controller’s Security record numbers establish their order. All three records below share the administrator’s subject logon ID `0x845AF`.

| Security event | Record | Evidence |
|---|---:|---|
| [4720 · Account created](../../05-Offense-Triage-Incident-Investigation/screenshots/06-account-creation-disabled-state-event-4720.png) | `73018` | The new account was `SOC-Lab-Test`. Its flags included `Account Disabled`. |
| [4728 · Member added](../../05-Offense-Triage-Incident-Investigation/screenshots/03-domain-admins-member-added-event-4728.png) | `73127` | `Administrator` added `SOC-Lab-Test` to `Domain Admins`. |
| [4729 · Member removed](../../05-Offense-Triage-Incident-Investigation/screenshots/04-domain-admins-member-removed-event-4729.png) | `73130` | The same administrator removed the same member from the group. |

## Assessment and response

**Benign True Positive** · Both rules detected the intended changes. The [account activity search](../../05-Offense-Triage-Incident-Investigation/screenshots/05-soc-lab-test-account-activity-aql.png) covered enablement, logons, Kerberos requests and credential validation from 17:20 on 20 Dec to midnight in QRadar. It returned only the creation event. The test plan accounted for the changes, and record `73130` confirmed the removal.

**Escalation criteria** · In production, escalate an unapproved `Domain Admins` addition immediately, even if the account is disabled or the change has already been reversed. Preserve the three records, verify the change with the directory owner and review activity by both the administrator and the new account.

[Investigation and AQL 01–02](../../05-Offense-Triage-Incident-Investigation/README.md#2-offense-3--privileged-group-membership) · [Microsoft · Security group audit events](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management)

## QRadar closure

![Offense 3 closed as Non-Issue with the analyst note confirming removal of SOC-Lab-Test from Domain Admins](../screenshots/01-privileged-group-membership-offense-closure.png)

[All reports and final assessment](../README.md) · [Project overview](../../README.md)
