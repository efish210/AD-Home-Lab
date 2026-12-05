# AD-Home-Lab
Active Directory lab covering domain administration, centralized logging, attack detection, and hardening

> **Status:** Domain built, audit logging and Sysmon deployed. Splunk SIEM running with DC01 forwarding logs. Next is WS01 forwarder, PowerShell logging, first detections.
>  **Last updated:** 2026-12-05

---

## Overview

This lab is a Windows domain used to practice the work of a SOC analyst and a systems administrator end to end:

1. Build and administer a realistic Active Directory environment.
2. Collect the proper telemetry (Windows Security auditing, Sysmon, PowerShell logging) and centralize it in a SIEM.
3. Simulate real attacks against the domain from an attacker VM.
4. Detect each attack with SIEM searches and alerts, and write up each one as an incident.
5. Harden the domain, measure the improvement, and re-run the attacks to prove the fixes work.

Each step will be documented here, including the obstacles encountered along the way and how they are solved.

---

## Lab environment
 
| Host | OS | IP | Role | Status |
|---|---|---|---|---|
| **DC01** | Windows Server 2016 | 10.1.1.10 | Domain controller and DNS for `ethanlabs.local` | ✅ Running |
| **WS01** | Windows 10 Pro | 10.1.1.20 | Domain-joined workstation (user `jdoe`) | ✅ Running |
| **SPLUNK01** | Ubuntu Server 24.04 LTS | 10.1.1.30 | Splunk Enterprise (SIEM) | ✅ Running |
| **Kali** | Kali Linux | 10.1.1.50 | Attacker | ⏳ Planned |

- **Hypervisor:** VirtualBox on a 48 GB RAM host
- **Network:** VirtualBox NAT Network `ADLab`, 10.1.1.0/24. Gateway 10.1.1.1, VirtualBox DHCP disabled, static addressing.
- **DNS:** every lab host uses DC01. DC01 forwards outside queries to upstream resolvers.

---

## Plan and progress

Status key: ✅ done · 🔄 in progress · ⏳ planned

### 1. Domain build and administration
| Item | Status | Notes |
|---|---|---|
| Rename server, static IP, isolated NAT Network | ✅ | DC01 at 10.1.1.10, DNS pointing to itself |
| Install AD DS and promote to a new forest (`ethanlabs.local`) | ✅ | Domain functional level 2016, DNS integrated |
| DNS forwarders for outside name resolution | ✅ | Forwards to upstream resolvers 1.1.1.1 and 8.8.8.8 |
| Join WS01 to the domain, create a standard domain user | ✅ | Verified with `nltest /dsgetdc` and `$env:LOGONSERVER` |
| Bulk user creation from CSV with PowerShell, OU structure, security groups | ⏳ | |
| File share with AGDLP permissions and GPO drive mapping | ⏳ | |
| DHCP role on DC01 | ⏳ | |
| AD Recycle Bin, system-state backup and restore, second DC | ⏳ |  |

### 2. Logging and visibility
| Item | Status | Notes |
|---|---|---|
| Advanced Audit Policy GPO (`SEC - Advanced Audit Policy`) linked at the domain | ✅ | See [Audit policy](#audit-policy) |
| Command-line logging for process creation (4688) | ✅ | |
| Security log raised to 512 MB | ✅ | |
| Sysmon v15 with the SwiftOnSecurity config on DC01 and WS01 | ✅ | |
| PowerShell Script Block Logging (4104) | ⏳ | |
| Splunk Enterprise on SPLUNK01, receiving on 9997, `wineventlog` and `sysmon` indexes | ✅ | Working pipeline DC01 -> forwarder -> SPLUNK01 -> Sysmon add-on |
| Splunk Universal Forwarder on DC01 and WS01 | 🔄 | DC01 done, WS01 next|
| Splunk Add-ons for Microsoft Windows and Sysmon | ✅ | |

### 3. Detection engineering
| Detection | Events | Status |
|---|---|---|
| Failed logons and brute force | 4625, 4771 | ⏳ |
| Account lockout | 4740 | ⏳ |
| New account created | 4720 | ⏳ |
| User added to a privileged group | 4728, 4732 | ⏳ |
| Security log cleared | 1102 | ⏳ |
| Domain recon commands (`nltest`, `net group`, `whoami /all`) | 4688, Sysmon 1 | ⏳ |
| Suspicious or encoded PowerShell | 4104 | ⏳ |
| "AD Security Overview" dashboard | — | ⏳ |

### 4. Adversary simulation and detection
Each attack gets written up covering what happened, the evidence from the logs, the detection, and how to prevent it.

| Attack | Tool | MITRE ATT&CK | Detection focus | Status |
|---|---|---|---|---|
| Password spraying | kerbrute / NetExec | T1110.003 | Bursts of 4771/4625 across many accounts from one source | ⏳ |
| Kerberoasting | Impacket `GetUserSPNs` | T1558.003 | 4769 with RC4 ticket encryption (0x17) | ⏳ |
| AS-REP roasting | Impacket `GetNPUsers` | T1558.004 | 4768 with pre-authentication type 0 | ⏳ |
| AD enumeration | BloodHound | T1087, T1069 | LDAP query volume, Sysmon network events | ⏳ |
| LSASS credential dumping | Mimikatz | T1003.001 | Sysmon 10 with `lsass.exe` as the target | ⏳ |
| DCSync | Impacket `secretsdump` | T1003.006 | 4662 with replication GUIDs from a machine that isn't a DC | ⏳ |

### 5. Hardening and validation
| Item | Status |
|---|---|
| Baseline PingCastle assessment | ⏳ |
| Turn off LLMNR and NBT-NS, require SMB signing | ⏳ |
| Account lockout policy, fine-grained password policy for admins | ⏳ |
| Protected Users group for privileged accounts | ⏳ |
| Tiered admin model (separate workstation-admin account) | ⏳ |
| LAPS for local administrator passwords | ⏳ |
| Fix the deliberately weak accounts (SPN password, pre-auth) | ⏳ |
| Re-run PingCastle and the attacks; record the improvement | ⏳ |

---

## Implementation details

### Audit Policy
GPO `SEC - Advanced Audit Policy`, linked at the domain root so it applies to DC01 and WS01. "Force audit policy subcategory settings" is enabled.

| Category | Subcategory | Setting | Key event IDs |
|---|---|---|---|
| Account Logon | Credential Validation | Success, Failure | 4776 |
| Account Logon | Kerberos Authentication Service | Success, Failure | 4768, 4771 |
| Account Logon | Kerberos Service Ticket Operations | Success, Failure | 4769 |
| Account Management | User Account Management | Success, Failure | 4720, 4740 |
| Account Management | Security Group Management | Success | 4728, 4732 |
| Logon/Logoff | Logon | Success, Failure | 4624, 4625 |
| Logon/Logoff | Special Logon | Success | 4672 |
| Logon/Logoff | Account Lockout | Failure | 4625 |
| DS Access | Directory Service Access | Success, Failure | 4662 |
| DS Access | Directory Service Changes | Success | 5136 |
| Detailed Tracking | Process Creation (with command line) | Success | 4688 |
| System | Security System Extension | Success | 4697 |
| Policy Change | Audit Policy Change | Success | 4719 |

**Validation:** generated and confirmed a 4720 (account created), a 4771 on DC01 for a bad password on WS01, and a 4688 with the full command line for `nltest /dclist:ethanlabs.local` run by a standard user.

![4688 nltest event](screenshots/4688-nltest.png) 

### Sysmon
Sysmon v15 installed on both Windows hosts with the [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config).

**4688 compared with Sysmon event 1** for the same `nltest` command, run in the same logon session: Sysmon added SHA256 and import hashes, `OriginalFileName` (`nltestrk.exe`, which catches renamed binaries), the parent's full command line, and a `ProcessGuid`. The Sysmon DNS event (22) for a later lookup had the same `ProcessGuid` as nltest's parent, which showed that one PowerShell window ran both. Both sources share the logon ID (`0x68568`), so the session can be traced across them.

![Sysmon event 1 for nltest](screenshots/sysmon-1-nltest.png)
*Sysmon event 1: `nltest` run by `jdoe`, with hashes, `OriginalFileName`, and the parent PowerShell's `ProcessGuid`.*
 
![Sysmon event 22 DNS query](screenshots/sysmon-22-dns.png)
*Sysmon event 22: the `wikipedia.org` lookup has the same `ProcessGuid` as nltest's parent, so one PowerShell session did both.*

---

## Troubleshooting log

Real roadblocks hit while building the lab. Each entry covers the symptoms, root cause, fix, and the takeaway. 

**1. Lab VMs were on isolated networks**
- **Symptoms:** Before joining WS01 to the domain, a network check with `Get-NetIPConfiguration` showed DC01 had no working IPv4 default gateway.
- **Root cause:** the adapters were on VirtualBox **NAT**, which isolates each VM.
- **Fix:** created a NAT Network (`ADLab`, 10.1.1.0/24) shared by all lab VMs, and set DC01's gateway to 10.1.1.1.
- **Takeaway:** VirtualBox "NAT" and "NAT Network" are different modes. Lab VMs that talk to each other need NAT Network.

---

## Skills demonstrated 
- Active Directory deployment, DNS, Group Policy, domain joins
- Windows audit policy design and event log analysis
- Sysmon deployment and event correlation (process GUIDs, logon IDs)
- Linux server administration (Ubuntu Server install, static IP, SSH)
- Splunk administration (receiving, indexes, add-ons, Universal Forwarder deployment)
- PowerShell scripting (reusable event-parsing functions with comment-based help)
  
---

## Repository structure
```
ad-home-lab/
├── README.md               ← this file: plan, progress, results
├── docs/                   ← detailed write-ups as they're completed
├── detections/             ← SPL searches, one file per detection
├── attacks/                ← incident-style write-ups per attack
├── configs/                ← GPO reports, Sysmon config, Splunk inputs
└── screenshots/
```

---

## Progress log
| Date | Update |
|---|---|
| 2026-11-24 | Built DC01 and the `ethanlabs.local` forest, joined WS01, deployed the audit policy GPO and Sysmon, validated events 4720, 4771, 4688 and Sysmon 1/22. Splunk setup paused: account creation and trial downloads on splunk.com returned server errors (HTTP 500). |
| 2026-12-04 | Rebuilt SPLUNK01 on Ubuntu Server 24.04, started the Splunk install. Installed Splunk Enterprise on the SPLUNK01, set up receiving on 9997, created wineventlog and sysmon indexes, deployed the Universal Forwarder on DC01 and confirmed Security and Sysmon events in Splunk. |
 
---
 
> **Disclaimer:** all attack techniques are run only inside this isolated lab, against systems I own.
