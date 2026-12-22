# 01 – Log Collection & Validation

**Status** · ✅ Completed

## Objective

Forward Windows events from three domain-joined hosts through WinCollect. Check the fields QRadar extracts against the original Windows Security and Sysmon payloads.

## Environment

| Component | Configuration |
|---|---|
| SIEM | IBM QRadar Community Edition 7.6.0 FP1, `192.168.1.100` |
| Client 1 | Windows 11, domain-joined `WINCT-CYBERMAN1`, `192.168.1.21` |
| Client 2 | Windows 11, domain-joined `WINCT-CYBERMAN2`, `192.168.1.24` |
| Domain controller | `WINSRV-CYBERMAN`, `192.168.1.10`, `Wincyberman.local` |
| Collection agent | IBM WinCollect 10.1.16 (64-bit), standalone |
| Windows channels | Security, System, Application |
| Sysmon channel (both clients) | `Microsoft-Windows-Sysmon/Operational` |
| Destination | `192.168.1.100:514`, TCP Syslog (RFC 3164) |

## 1. Windows Event Collection on Client 1

### Local Sources and Service

**Dashboard → Top Sources** in WinCollect listed the local Security, System, and Application channels.

![WinCollect dashboard listing three local Windows event sources](screenshots/01-wincollect-dashboard.png)

In **Windows Services → IBM WinCollect**, the service was running under `NT SERVICE\WinCollect` with automatic startup.

![IBM WinCollect running with automatic startup in Windows Services](screenshots/02-wincollect-service-running.png)

### Destination and Event Delivery

In **WinCollect → Destinations → QRadar**, the enabled destination used `SYSLOG-RFC3164` over TCP to `192.168.1.100:514`. **Test Connection** reported an existing TCP connection. The 10,000 EPS setting is the agent's forwarding limit.

![WinCollect destination settings and successful TCP connection test](screenshots/03-wincollect-destination-test-success.png)

In **QRadar → Log Activity**, a **Quick Filter** for `192.168.1.21` returned both successful and failed logons. The **Log Source** column identified `WindowsAuthServer @ WINCT-CYBERMAN1`.

![Log Activity results for Client 1 showing successful and failed logons](screenshots/04-qradar-windows-events-received.png)

## 2. Sysmon on Client 1

### Installation and Event Selection

On Client 1, the Sysmon installation validated the configuration against schema `4.91` and started the driver and service.

```cmd
sysmon -i C:\Sysmon\sysmonconfig.xml
```

![Sysmon installation output confirming schema validation and service startup](screenshots/05-sysmon-installation-success.png)

The shared [Sysmon configuration](config/sysmonconfig.xml) enables SHA-256 hashing and disables DNS lookups. Its image filters determine which processes generate each event type.

| Sysmon event | Selection in the XML |
|---|---|
| 1 · Process Create | `cmd.exe`, `powershell.exe`, `pwsh.exe`, `whoami.exe`, `net.exe`, `notepad.exe` |
| 3 · Network Connection | `powershell.exe`, `pwsh.exe`, `curl.exe` |
| 5 · Process Terminated | Only `C:\Sysmon\NeverRun_Process.exe`, an intentionally absent test image |

![Sysmon configuration file with process, termination, and network filters](screenshots/06-sysmon-configuration.png)

### WinCollect XPath Subscription

Under **WinCollect → Local Sources**, the `Sysmon` source uses **Microsoft Windows Events → XPath → Sysmon**. The subscription reads the operational channel. Sysmon applies the image filters on the endpoint.

```xml
<QueryList>
  <Query Id="0" Path="Microsoft-Windows-Sysmon/Operational">
    <Select Path="Microsoft-Windows-Sysmon/Operational">*</Select>
  </Query>
</QueryList>
```

![WinCollect Sysmon source and structured XPath query](screenshots/07-wincollect-sysmon-xpath.png)

### Real-Time Events

In **Log Activity → Real Time**, the filter `Source or Destination IP is 192.168.1.21` showed two `Process Create` rows for `Wincyberman1`. Opening a process record exposes the provider and channel in the raw payload.

![Client 1 process creation events in the QRadar real-time view](screenshots/08-qradar-sysmon-realtime-events.png)

### Sysmon Event ID 1 – Process Creation

The command below ran from Command Prompt on Client 1. In **Log Activity → Process Create → Payload Information**, the Sysmon event recorded `cmd.exe` as the parent, PowerShell PID `5908`, the command line, and the executable's SHA-256 hash.

```cmd
powershell.exe -NoProfile -Command "Test-NetConnection -ComputerName 192.168.1.100 -Port 443"
```

![Sysmon process creation payload showing PID 5908 and the full PowerShell command line](screenshots/09-qradar-sysmon-process-creation.png)

### Sysmon Event ID 3 – Network Connection

Sysmon event `3` recorded PowerShell PID `11896` initiating a TCP connection from `192.168.1.21:60029` to `192.168.1.100:443`. The Client 1 captures show distinct processes. [Stage 02](../02-Event-Analysis-AQL/README.md#process-attribution-via-sysmon-process-guid) uses a shared process GUID to link execution and network activity on Client 2.

![Sysmon network event for PowerShell PID 11896 connecting to QRadar on TCP port 443](screenshots/10-qradar-sysmon-network-connection.png)

## 3. Domain Controller Integration

### Advanced Audit Policy

The `SOC-DC-AuditPolicy` GPO applies to the **Domain Controllers** OU in `Wincyberman.local`. It enables the advanced audit subcategory override and **Include command line in process creation events**. The default domain policies remain unchanged.

| Category | Subcategories | Audit setting |
|---|---|---|
| Account Logon | Credential Validation, Kerberos Authentication Service, Kerberos Service Ticket Operations | Success and Failure |
| Account Management | User Account Management | Success and Failure |
| Account Management | Security Group Management, Computer Account Management | Success |
| Logon/Logoff | Logon, Network Policy Server | Success and Failure |
| Logon/Logoff | Logoff, Account Lockout, Special Logon | Success |
| Detailed Tracking | Process Creation | Success |
| DS Access | Directory Service Access, Directory Service Changes | Success |
| System | Security System Extension, Security State Change | Success |
| System | System Integrity, Other System Events | Success and Failure |
| Policy Change | Audit Policy Change, Authentication Policy Change | Success |

After the policy refresh, `gpresult` confirmed that `WINSRV-CYBERMAN` received the GPO. The full and category-specific `auditpol` checks verified the settings above.

```powershell
gpupdate /force
gpresult /r /scope computer
auditpol /get /category:*
auditpol /get /category:"Policy Change"
```

### WinCollect and Log Source

The domain controller reached the QRadar listener on TCP port `514`. PowerShell returned `TcpTestSucceeded: True`.

```powershell
Test-NetConnection 192.168.1.100 -Port 514
```

The standalone WinCollect **Quick** installation forwards the Security, System, and Application channels. In **Log Activity**, `Log Source (Indexed) Equals WindowsAuthServer @ WINSRV-CYBERMAN` isolates domain controller records even when a client supplies the source IP.

### Windows Security Event ID 4688 – Process Creation

Running this command in PowerShell created an identifiable process on the domain controller.

```powershell
cmd.exe /c whoami
```

**Event Viewer → Windows Logs → Security → 4688** showed `Administrator`, `cmd.exe`, the PowerShell parent, and the full command line.

![Event Viewer showing the domain controller process creation event and command line](screenshots/11-dc-event-4688-command-line-validation.png)

In QRadar, **A new process has been created** showed QID `5000862`. The parsed `Process Name`, `Parent Process Name`, and `Command` fields agreed with the Security payload for this command.

![QRadar Security 4688 event with the parsed command and parent process](screenshots/12-dc-qradar-event-4688-validation.png)

### Active Directory Account Management

In **Active Directory Users and Computers → WinSrvUsers → New → User**, the administrator created the temporary account `SOC-Test`. Opening Security event `4720` in QRadar showed QID `5000892`, `Username = Administrator`, and `Target Username = SOC-Test`.

![QRadar event 4720 distinguishing the creator from the new domain account](screenshots/13-dc-qradar-event-4720-user-creation.png)

Selecting **SOC-Test → Delete** in the same OU generated Security event `4726`. The QRadar payload identified the same administrator and target account. The [account lifecycle search](../02-Event-Analysis-AQL/README.md#account-lifecycle) also shows the intervening `4738` changes.

![Security event 4726 recording deletion of SOC-Test on the domain controller](screenshots/14-dc-qradar-event-4726-user-deletion.png)

### Windows Security Event ID 4768 – Kerberos Authentication

During domain authentication from Client 2, the domain controller recorded a ticket-granting ticket request. Opening **A Kerberos authentication ticket (TGT) was requested** showed `Wincyberman2` requesting `krbtgt` from `192.168.1.24`. The destination was `192.168.1.10` and result code `0x0` indicated success.

![Domain controller event 4768 showing a successful TGT request from Client 2](screenshots/15-dc-qradar-event-4768-kerberos-authentication.png)

## 4. Client 2 Integration

### Connectivity and Windows Collection

Client 2 reached QRadar on TCP/514 and uses the same WinCollect destination as Client 1. The administrator installed WinCollect with elevated credentials. Local Administrators group membership remained unchanged for the domain user and the WinCollect virtual account.

### Windows Security Event ID 4624 – Successful Logon

The `4624` event for `Wincyberman2` on `WindowsAuthServer @ WINCT-CYBERMAN2` has QID `5000830`. Logon type `11` identifies a cached interactive logon. The source was `127.0.0.1` and the destination was `192.168.1.24`. The [authentication building block](../03-Detection-Engineering/README.md#authentication-building-block-configuration) defines how the rules handle loopback logons.

![Client 2 Security event 4624 showing cached interactive logon type 11](screenshots/16-client2-qradar-windows-event-validation.png)

### Sysmon Collection and Network Validation

Client 2 used the same [Sysmon configuration](config/sysmonconfig.xml) and installation command as Client 1. The [XPath subscription](#wincollect-xpath-subscription) was entered manually in WinCollect. The dashboard then listed four sources, including Sysmon.

The validation commands exercised process creation and an outbound TCP connection.

```powershell
whoami
cmd.exe /c whoami
Test-NetConnection 192.168.1.100 -Port 443
```

**Log Activity** listed `Process Create` events for `Wincyberman2`. In **Network connection detected**, Sysmon event `3` showed PowerShell PID `6388` initiating a TCP connection from `192.168.1.24:63045` to `192.168.1.100:443`. The payload recorded `Protocol: tcp` and `Initiated: true`.

![Client 2 Sysmon event 3 identifying the PowerShell process and outbound TCP connection](screenshots/17-client2-qradar-sysmon-validation.png)

## 5. Centralized Endpoint Audit Policy

The `SOC-Endpoint-AuditPolicy` GPO applies to both clients through the `WinSrvComputer` OU. It covers 15 audit subcategories, including Process Creation, Security System Extension, Credential Validation, and User Account Management. It enables the subcategory override and includes command lines in process creation events.

The same checks ran on both clients.

```powershell
gpupdate /force
gpresult /r /scope computer
auditpol /get /category:*
```

Both computer reports listed `SOC-Endpoint-AuditPolicy`. The effective policy included successful Process Creation auditing, and QRadar received Security event `4688` from Client 2 ([stage 02](../02-Event-Analysis-AQL/README.md#windows-process-creation-payload-analysis)).

## Collection Scope

- **Capacity.** The appliance allocation was 100 events per second (EPS) and 5,000 flows per minute (FPM). Search totals reflect the records QRadar collected in each window.
- **Transport.** WinCollect forwards Syslog over TCP/514 within the lab network.
- **Detection inputs.** The [five custom rules](../03-Detection-Engineering/README.md#1-rule-configuration) use Windows Security events. Sysmon provides [process and network context](../02-Event-Analysis-AQL/README.md#process-attribution-via-sysmon-process-guid) for investigation.

## References

- Microsoft Learn · [Windows Event Log subscriptions and XPath queries](https://learn.microsoft.com/en-us/windows/win32/wes/consuming-events)
- Microsoft Learn · [Sysmon events and configuration](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Advanced Audit Policy settings](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
- Microsoft Learn · [4624 – Successful logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [4688 – Process creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) · [4768 – Kerberos TGT request](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768)

## Outcome

QRadar received Windows Security events from all three hosts and Sysmon process and network events from both clients. The account, process, and network fields captured here provide the starting point for the AQL investigations.

**Next stage** · [02 – Event Analysis & AQL](../02-Event-Analysis-AQL/README.md)

[Back to project overview](../README.md)
