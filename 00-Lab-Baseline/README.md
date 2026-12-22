# 00 – Lab Baseline

**Status** · ✅ Completed

## Objective

Verify that the QRadar console is available and that Client 1 can reach the Syslog listener before onboarding Windows logs.

## Environment

| Component | Configuration |
|---|---|
| SIEM | IBM QRadar Community Edition 7.6.0 FP1 |
| QRadar network interface | `ens160` |
| QRadar IPv4 address | `192.168.1.100/24` |
| Client 1 | Windows 11, domain-joined `WINCT-CYBERMAN1` |
| Client IPv4 address | `192.168.1.21/24` |
| Default gateway | `192.168.1.1` |

## 1. QRadar System Validation

### Web Interface

**Dashboard → Threat and Security Monitoring** confirmed access to the QRadar console.

![QRadar Threat and Security Monitoring dashboard before Windows onboarding](screenshots/01-qradar-initial-dashboard.png)

### Appliance Version

The **About** window identifies QRadar 7.6.0 FP1, build `20260710212409`.

![QRadar version and installed options](screenshots/02-qradar-version.png)

### Tomcat Service

On the QRadar appliance, the service check returned `active (running)` for `tomcat.service`.

```bash
systemctl status tomcat
```

![Tomcat service active and running on QRadar](screenshots/03-qradar-tomcat-service-status.png)

## 2. Network Connectivity

### QRadar Network Interface

The IPv4 address listing showed `ens160` in the `UP` state with address `192.168.1.100/24`. This address became the WinCollect destination.

```bash
ip -4 addr
```

![IPv4 address and interface state for ens160](screenshots/04-qradar-network-interface.png)

### Client 1 to QRadar

Client 1 reached the QRadar Syslog listener at `192.168.1.100:514`. The PowerShell test used `192.168.1.21` as its source and returned `TcpTestSucceeded: True`.

```powershell
Test-NetConnection 192.168.1.100 514
```

![TCP connection from Client 1 to QRadar on port 514](screenshots/05-windows-to-qradar-tcp-514-initial.png)

The named parameters make the destination and port explicit. The output identifies `Ethernet0` as the client interface.

```powershell
Test-NetConnection -ComputerName 192.168.1.100 -Port 514
```

![PowerShell command and successful TCP connection to 192.168.1.100 on port 514](screenshots/06-windows-to-qradar-tcp-514.png)

## References

- Microsoft Learn · [Test-NetConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/test-netconnection)

## Outcome

The console was accessible, Tomcat was running, and the TCP listener accepted a connection from Client 1. [Stage 01](../01-Log-Collection/README.md#destination-and-event-delivery) verifies delivery of Windows events to the same destination.

**Next stage** · [01 – Log Collection & Validation](../01-Log-Collection/README.md)

[Back to project overview](../README.md)
