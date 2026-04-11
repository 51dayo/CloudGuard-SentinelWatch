# CloudGuard-SentinelWatch
## Cloud-Native Threat Detection & Monitoring with Microsoft Sentinel + Defender XDR

![Platform](https://img.shields.io/badge/Platform-Microsoft%20Azure-0078D4?style=flat-square&logo=microsoftazure)
![SIEM](https://img.shields.io/badge/SIEM-Microsoft%20Sentinel-00B4D8?style=flat-square)
![EDR](https://img.shields.io/badge/EDR-Defender%20XDR-FF6B35?style=flat-square)
![Status](https://img.shields.io/badge/Status-Completed-28A745?style=flat-square)
![MITRE](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red?style=flat-square)

---

## Overview

This project demonstrates a fully operational cloud-native Security Operations Centre (SOC) pipeline — from endpoint onboarding to real-time threat detection, automated incident creation, and workbook-driven analysis. Built on Microsoft Azure, it integrates **Microsoft Sentinel** as the SIEM with **Windows Security Events** ingestion, simulated adversary behaviour via **Atomic Red Team**, and custom **KQL detection rules** that automatically surface incidents in Sentinel.

The lab extends an existing on-premises Active Directory environment — both endpoints are domain-joined Windows machines previously used for AD attack simulations — making this a realistic hybrid enterprise architecture.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    On-Premises VMware Lab                        │
│                                                                  │
│  ┌──────────────────────┐    ┌──────────────────────┐           │
│  │   Windows Server     │    │   Windows Client     │           │
│  │   (Domain Controller)│    │   (Domain-Joined)    │           │
│  │                      │    │                      │           │
│  │  • Sysmon            │    │  • Sysmon            │           │
│  │  • Atomic Red Team   │    │  • Atomic Red Team   │           │
│  │  • AMA Agent         │    │  • AMA Agent         │           │
│  │  • Azure Arc         │    │  • Azure Arc         │           │
│  └──────────┬───────────┘    └──────────┬───────────┘           │
│             │                           │                        │
└─────────────┼───────────────────────────┼────────────────────────┘
              │     Azure Arc Bridge       │
              ▼                           ▼
┌─────────────────────────────────────────────────────────────────┐
│                      Microsoft Azure                             │
│                                                                  │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │              Log Analytics Workspace                     │    │
│  │                                                          │    │
│  │   SecurityEvent table │ Event table (Sysmon)            │    │
│  └──────────────────────────────┬──────────────────────────┘    │
│                                 │                                │
│                                 ▼                                │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │              Microsoft Sentinel                          │    │
│  │                                                          │    │
│  │   Data Connectors  │  KQL Analytics Rules               │    │
│  │   Incidents        │  Workbook Dashboard                 │    │
│  └─────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────┘
```

> Replace with your own architecture diagram screenshot once uploaded:
>
> ![Architecture Diagram](assets/images/architecture-diagram.png)

---

## Environment

| Component | Details |
|---|---|
| Hypervisor | VMware Workstation |
| Endpoint 1 | Windows Server 2022 — Domain Controller (domain-joined) |
| Endpoint 2 | Windows 10/11 Client — Domain-joined |
| Cloud | Microsoft Azure (free tier) |
| SIEM | Microsoft Sentinel |
| Onboarding | Azure Arc (hybrid machine management) |
| Agent | Azure Monitor Agent (AMA) |
| Telemetry | Sysmon + Windows Security Events |
| Simulation | Atomic Red Team |
| Query Language | KQL (Kusto Query Language) |

---

## Project Phases

### Phase 1 — Endpoint Onboarding via Azure Arc

Both Windows machines (Server and Client) were onboarded to Azure using **Azure Arc**, enabling Microsoft to manage and monitor them as Azure resources despite running on-premises in VMware.

**Why Azure Arc?**
Standard Azure Monitor Agent deployment assumes cloud-native VMs. For on-premises domain-joined machines, Azure Arc creates the necessary bridge — registering each machine in Azure Resource Manager so AMA can be deployed and managed centrally.

**Steps completed:**
- Downloaded the Azure Arc onboarding script from the Azure portal
- Ran the PowerShell onboarding script on each VM as Administrator
- Confirmed both machines appeared under **Azure Arc > Servers** in the portal
- Verified agent health status showed **Connected**

<br>

**1.1 — Azure Arc onboarding script running on the Windows Server:**

![Azure Arc onboarding script running in PowerShell](screenshots/arc-onboarding-script.png)

<br>

**1.2 — Both machines showing Connected status in the Azure portal:**

![Azure Arc — both servers connected](screenshots/arc-servers-connected.png)

---

### Phase 2 — Sentinel Workspace & Data Connector Setup

**Log Analytics Workspace** was created as the data backend for Sentinel, followed by enabling Sentinel on top of it.

**Data connector deployed:** Windows Security Events via AMA

<br>

**2.1 — Log Analytics Workspace created in Azure portal:**

![Log Analytics Workspace created](screenshots/log-analytics-workspace.png)

<br>

**2.2 — Microsoft Sentinel enabled on the workspace:**

![Microsoft Sentinel enabled on workspace](screenshots/sentinel-enabled.png)

<br>

**2.3 — Windows Security Events solution installed from Content Hub:**

![Content Hub — Windows Security Events solution installed](screenshots/content-hub-installed.png)

<br>

**2.4 — Data Collection Rule (DCR) configured and targeting both VMs:**

The DCR was created inside the connector page with the following settings:
- Rule name: `sentinel-lab-dcr`
- Resources: Windows Server + Windows Client (both Arc-registered)
- Event tier: **Common** (logon events, process creation, account changes, privilege use)

![Data Collection Rule — both VMs added as resources](screenshots/dcr-configuration.png)

<br>

**2.5 — Data connector showing Active status:**

![Windows Security Events connector — Active](screenshots/data-connector-active.png)

<br>

**2.6 — Log ingestion validated with KQL query in Sentinel Logs:**

```kql
SecurityEvent
| take 10
```

![Sentinel Logs — SecurityEvent results confirming ingestion from both VMs](screenshots/log-ingestion-verified.png)

Both VMs confirmed sending events. Sysmon telemetry also flows through the Windows Event Log channel and is captured under the `Event` table.

---

### Phase 3 — Attack Simulation with Atomic Red Team

Two MITRE ATT&CK techniques were executed on the **Windows Client** using Atomic Red Team to generate realistic adversary telemetry.

| Technique | ID | Tactic | Description |
|---|---|---|---|
| PowerShell execution | T1059.001 | Execution | Simulates encoded/obfuscated PowerShell commands used by attackers to execute payloads |
| Local account creation | T1136.001 | Persistence | Creates a local user account — a common attacker backdoor for maintaining access |

<br>

**3.1 — T1059.001 executed on Windows Client (PowerShell as Administrator):**

```powershell
Invoke-AtomicTest T1059.001
```

![Atomic Red Team — T1059.001 PowerShell test running](screenshots/atomictest-t1059-execution.png)

<br>

**3.2 — T1136.001 executed on Windows Client (PowerShell as Administrator):**

```powershell
Invoke-AtomicTest T1136.001
```

![Atomic Red Team — T1136.001 local account creation test running](screenshots/atomictest-t1136-execution.png)

<br>

**3.3 — Attack events visible in Sentinel Logs within minutes of execution:**

```kql
SecurityEvent
| where TimeGenerated > ago(30m)
| where EventID in (4688, 4720)
| project TimeGenerated, Computer, EventID, Account, CommandLine
| sort by TimeGenerated desc
```

![Sentinel Logs — EventID 4688 and 4720 from attack simulation](screenshots/attack-events-in-sentinel.png)

---

### Phase 4 — KQL Detection Rules

Custom KQL detection queries were written for each simulated technique and deployed as **Scheduled Analytics Rules** in Sentinel.

---

#### Detection 1 — Suspicious PowerShell Execution (T1059.001)

Identifies process creation events where PowerShell is invoked with flags commonly used to obfuscate or hide malicious commands.

```kql
SecurityEvent
| where EventID == 4688
| where Process has "powershell.exe"
| where CommandLine has_any (
    "EncodedCommand", "-enc", "-e ",
    "bypass", "hidden", "downloadstring",
    "iex", "Invoke-Expression")
| project TimeGenerated, Computer, Account, CommandLine, ParentProcessName
| sort by TimeGenerated desc
```

**4.1 — Query returning results against the simulated attack data:**

![KQL T1059.001 — query results showing PowerShell detection hit](screenshots/kql-t1059-results.png)

---

#### Detection 2 — New Local Account Created (T1136.001)

Flags new local user account creation events — a persistence indicator when created outside of normal administrative workflows. Machine accounts (ending with `$`) are excluded as these are expected in AD environments.

```kql
SecurityEvent
| where EventID == 4720
| where TargetUserName !endswith "$"
| project TimeGenerated, Computer, SubjectUserName,
          TargetUserName, Activity
| sort by TimeGenerated desc
```

**4.2 — Query returning results against the simulated attack data:**

![KQL T1136.001 — query results showing new account creation hit](screenshots/kql-t1136-results.png)

---

**Analytics Rule configuration (applied to both detections):**

| Setting | Value |
|---|---|
| Rule type | Scheduled query rule |
| Run frequency | Every 5 hours |
| Lookback period | Last 5 hours |
| Alert threshold | Greater than 0 results |
| Incident creation | Enabled — one incident per alert |
| MITRE tactic mapped | Execution (T1059.001) / Persistence (T1136.001) |
| Severity | Medium |

<br>

**4.3 — Analytics Rule logic configured in Sentinel:**

![Sentinel Analytics Rule — rule logic and KQL tab](screenshots/analytics-rule-config.png)

<br>

**4.4 — MITRE ATT&CK tactic and technique mapped to the rule:**

![Sentinel Analytics Rule — MITRE ATT&CK mapping](screenshots/analytics-rule-mitre-mapping.png)

<br>

**4.5 — Both analytics rules Active and scheduled:**

![Sentinel Analytics — both rules showing Active status](screenshots/analytics-rules-active.png)

---

### Phase 5 — Incidents & Workbook Dashboard

#### Incidents

With analytics rules live, Sentinel automatically created incidents when the rules fired against the simulated attack data. Each incident contains the full alert timeline, affected entities, and raw evidence for investigation.

**5.1 — Sentinel Incidents panel — both T1059 and T1136 incidents auto-created:**

![Sentinel Incidents — automatically generated incidents](screenshots/sentinel-incidents.png)

<br>

**5.2 — Incident detail view showing entities, timeline, and alert evidence:**

![Sentinel Incident — full investigation view with entities and timeline](screenshots/incident-detail-view.png)

---

#### Workbook Dashboard

A Sentinel **Workbook** was created under **Sentinel > Workbooks > Add workbook** for visual analysis of security events and incident trends across both endpoints.

**Tiles included:**

| Tile | Visualisation | Query basis |
|---|---|---|
| Security events over time | Line chart | SecurityEvent \| bin by hour |
| Failed logons by account | Bar chart | EventID 4625 grouped by Account |
| New accounts created | Table | EventID 4720 |
| Suspicious PowerShell commands | Table | EventID 4688 + CommandLine filter |
| Incidents by severity | Pie chart | SecurityIncident table |
| Event volume by computer | Bar chart | SecurityEvent grouped by Computer |

<br>

**5.3 — Completed Sentinel Workbook dashboard:**

![Sentinel Workbook — security event analysis dashboard](screenshots/workbook-dashboard.png)

---

## Repository Structure

```
CloudGuard-SentinelWatch/
├── README.md                               # This file
├── detections/
│   ├── T1059.001-powershell.kql            # Suspicious PowerShell execution
│   └── T1136.001-local-account.kql        # New local account creation
├── docs/
│   ├── report.md                           # Full technical lab report
│   └── architecture.md                    # Network and data flow diagram
└── screenshots/
    ├── architecture-diagram.png            # Phase 0 — lab topology
    ├── arc-onboarding-script.png           # Phase 1.1
    ├── arc-servers-connected.png           # Phase 1.2
    ├── log-analytics-workspace.png         # Phase 2.1
    ├── sentinel-enabled.png                # Phase 2.2
    ├── content-hub-installed.png           # Phase 2.3
    ├── dcr-configuration.png               # Phase 2.4
    ├── data-connector-active.png           # Phase 2.5
    ├── log-ingestion-verified.png          # Phase 2.6
    ├── atomictest-t1059-execution.png      # Phase 3.1
    ├── atomictest-t1136-execution.png      # Phase 3.2
    ├── attack-events-in-sentinel.png       # Phase 3.3
    ├── kql-t1059-results.png               # Phase 4.1
    ├── kql-t1136-results.png               # Phase 4.2
    ├── analytics-rule-config.png           # Phase 4.3
    ├── analytics-rule-mitre-mapping.png    # Phase 4.4
    ├── analytics-rules-active.png          # Phase 4.5
    ├── sentinel-incidents.png              # Phase 5.1
    ├── incident-detail-view.png            # Phase 5.2
    └── workbook-dashboard.png              # Phase 5.3
```

---

## Detection Coverage

| MITRE Technique | ID | Tactic | Log Source | Sentinel Table | Rule Status |
|---|---|---|---|---|---|
| PowerShell execution | T1059.001 | Execution | Windows Security Events | SecurityEvent | Active |
| Local account creation | T1136.001 | Persistence | Windows Security Events | SecurityEvent | Active |

---

## Key Skills Demonstrated

- **Azure Arc** — onboarding on-premises domain-joined machines to Azure for hybrid management
- **Microsoft Sentinel** — workspace creation, content hub, data connector deployment
- **Azure Monitor Agent (AMA)** — agent deployment and data collection rule configuration
- **KQL (Kusto Query Language)** — writing detection queries against real attack telemetry
- **Detection engineering** — mapping MITRE ATT&CK techniques to log-based analytics rules
- **Atomic Red Team** — executing controlled adversary simulations for detection validation
- **Sentinel Workbooks** — building dashboards for security event visualisation
- **Incident management** — automated incident creation and triage workflow

---

## What I Would Improve

- **SOAR integration** — connect Sentinel to Logic Apps or Shuffle to auto-respond to incidents (e.g., disable a user account when T1136 fires)
- **Additional detections** — add rules for T1003 (credential dumping), T1547 (registry persistence), and T1110 (brute force) using existing Hydra attack data
- **Threat intelligence** — integrate Microsoft Threat Intelligence connector to enrich alerts with known malicious IPs/domains
- **Sysmon-specific rules** — leverage the `Event` table for deeper detections using Sysmon Event IDs (1, 3, 8, 22) that Windows Security Events alone cannot surface
- **Multi-stage incident correlation** — chain T1059 → T1136 as a multi-step incident to simulate a realistic attack sequence
- **Cost monitoring** — set up Azure Monitor budget alerts to track ingestion costs at scale

---

## Certifications This Project Maps To

| Exam | Name | Relevance |
|---|---|---|
| SC-200 | Microsoft Security Operations Analyst | Core — Sentinel, KQL, Defender XDR are primary exam domains |
| AZ-900 | Azure Fundamentals | Azure portal, resource groups, Arc, Monitor |
| SC-900 | Microsoft Security Fundamentals | Sentinel overview, Defender suite, zero trust |
| CySA+ | CompTIA Cybersecurity Analyst | Threat detection, log analysis, incident response |

---

## Related Projects

- [Active Directory Attack & Defence Lab](../AD-Lab) — Splunk, Sysmon, Hydra brute force simulation (prerequisite lab)

---

*Part of a cybersecurity portfolio covering EDR, SOAR, cloud SIEM, threat intelligence, deception technology, and vulnerability management.*| Endpoint 1 | Windows Server 2022 — Domain Controller (domain-joined) |
| Endpoint 2 | Windows 10/11 Client — Domain-joined |
| Cloud | Microsoft Azure (free tier) |
| SIEM | Microsoft Sentinel |
| Onboarding | Azure Arc (hybrid machine management) |
| Agent | Azure Monitor Agent (AMA) |
| Telemetry | Sysmon + Windows Security Events |
| Simulation | Atomic Red Team |
| Query Language | KQL (Kusto Query Language) |

---

## Project Phases

### Phase 1 — Endpoint Onboarding via Azure Arc

Both Windows machines (Server and Client) were onboarded to Azure using **Azure Arc**, enabling Microsoft to manage and monitor them as Azure resources despite running on-premises in VMware.

**Why Azure Arc?**
Standard Azure Monitor Agent deployment assumes cloud-native VMs. For on-premises domain-joined machines, Azure Arc creates the necessary bridge — registering each machine in Azure Resource Manager so AMA can be deployed and managed centrally.

**Steps completed:**
- Downloaded the Azure Arc onboarding script from the Azure portal
- Ran the script on each VM (Windows Server and Windows Client)
- Confirmed both machines appeared under **Azure Arc > Servers** in the portal
- Verified agent health status showed **Connected**

---

### Phase 2 — Sentinel Workspace & Data Connector Setup

**Log Analytics Workspace** was created as the data backend for Sentinel, followed by enabling Sentinel on top of it.

**Data connector deployed:** Windows Security Events via AMA

- Navigated to **Sentinel > Content Hub** and installed the **Windows Security Events** solution
- Opened the data connector and created a **Data Collection Rule (DCR)**
- Targeted both Arc-onboarded VMs as resources under the DCR
- Selected **Common** event set (covers logon events, process creation, account changes)
- After ~10 minutes, validated ingestion in **Sentinel > Logs** using:

```kql
SecurityEvent
| take 10
```

Both VMs confirmed sending events. Sysmon telemetry also flows through the Windows Event Log channel and is captured under the `Event` table.

---

### Phase 3 — Attack Simulation with Atomic Red Team

Two MITRE ATT&CK techniques were executed on the **Windows Client** using Atomic Red Team to generate realistic adversary telemetry.

| Technique | ID | Tactic | Description |
|---|---|---|---|
| PowerShell execution | T1059.001 | Execution | Simulates encoded/obfuscated PowerShell commands used by attackers to execute payloads |
| Local account creation | T1136.001 | Persistence | Creates a local user account — a common attacker backdoor for maintaining access |

**Commands executed:**

```powershell
# Run on Windows Client — PowerShell (Administrator)
Invoke-AtomicTest T1059.001
Invoke-AtomicTest T1136.001
```

Both tests generated log events visible in Sentinel within minutes of execution.

---

### Phase 4 — KQL Detection Rules

Custom KQL detection queries were written for each simulated technique and deployed as **Scheduled Analytics Rules** in Sentinel.

---

#### Detection 1 — Suspicious PowerShell Execution (T1059.001)

Identifies process creation events where PowerShell is invoked with flags commonly used to obfuscate or hide malicious commands.

```kql
SecurityEvent
| where EventID == 4688
| where Process has "powershell.exe"
| where CommandLine has_any (
    "EncodedCommand", "-enc", "-e ",
    "bypass", "hidden", "downloadstring",
    "iex", "Invoke-Expression")
| project TimeGenerated, Computer, Account, CommandLine, ParentProcessName
| sort by TimeGenerated desc
```

---

#### Detection 2 — New Local Account Created (T1136.001)

Flags new local user account creation events — a persistence indicator when created outside of normal administrative workflows.

```kql
SecurityEvent
| where EventID == 4720
| where TargetUserName !endswith "$"
| project TimeGenerated, Computer, SubjectUserName,
          TargetUserName, Activity
| sort by TimeGenerated desc
```

---

**Analytics Rule configuration (applied to both detections):**

| Setting | Value |
|---|---|
| Rule type | Scheduled query rule |
| Run frequency | Every 5 hours |
| Lookback period | Last 5 hours |
| Alert threshold | Greater than 0 results |
| Incident creation | Enabled — one incident per alert |
| MITRE tactic mapped | Execution (T1059.001) / Persistence (T1136.001) |
| Severity | Medium |

---

### Phase 5 — Workbook Dashboard

A Sentinel **Workbook** was created for visual analysis of security events and incident trends across both endpoints.

**Tiles included:**

| Tile | Visualisation | Query basis |
|---|---|---|
| Failed logons over time | Line chart | SecurityEvent \| EventID 4625 |
| Top targeted accounts | Bar chart | Aggregated by Account |
| New accounts created | Table | EventID 4720 |
| Suspicious PowerShell activity | Table | EventID 4688 + CommandLine filter |
| Incidents by severity | Pie chart | SecurityIncident table |
| Events by computer | Bar chart | Aggregated by Computer |

---

## Repository Structure

```
CloudGuard-SentinelWatch/
├── README.md                          # This file
├── detections/
│   ├── T1059.001-powershell.kql       # Suspicious PowerShell execution
│   └── T1136.001-local-account.kql   # New local account creation
├── docs/
│   ├── report.md                      # Full technical lab report
│   └── architecture.md               # Network and data flow diagram
└── screenshots/
    ├── azure-arc-connected.png
    ├── data-connector-status.png
    ├── sentinel-incidents.png
    ├── kql-results-t1059.png
    ├── kql-results-t1136.png
    └── workbook-dashboard.png
```

---

## Detection Coverage

| MITRE Technique | ID | Tactic | Log Source | Sentinel Table | Rule Status |
|---|---|---|---|---|---|
| PowerShell execution | T1059.001 | Execution | Windows Security Events | SecurityEvent | Active |
| Local account creation | T1136.001 | Persistence | Windows Security Events | SecurityEvent | Active |

---

## Key Skills Demonstrated

- **Azure Arc** — onboarding on-premises domain-joined machines to Azure for hybrid management
- **Microsoft Sentinel** — workspace creation, content hub, data connector deployment
- **Azure Monitor Agent (AMA)** — agent deployment and data collection rule configuration
- **KQL (Kusto Query Language)** — writing detection queries against real attack telemetry
- **Detection engineering** — mapping MITRE ATT&CK techniques to log-based analytics rules
- **Atomic Red Team** — executing controlled adversary simulations for detection validation
- **Sentinel Workbooks** — building dashboards for security event visualisation
- **Incident management** — automated incident creation and triage workflow

---

## What I Would Improve

- **SOAR integration** — connect Sentinel to Logic Apps or Shuffle to auto-respond to incidents (e.g., disable a user account when T1136 fires)
- **Additional detections** — add rules for T1003 (credential dumping), T1547 (registry persistence), and T1110 (brute force) using existing Hydra attack data
- **Threat intelligence** — integrate Microsoft Threat Intelligence connector to enrich alerts with known malicious IPs/domains
- **Sysmon-specific rules** — leverage the `Event` table for deeper detections using Sysmon Event IDs (1, 3, 8, 22) that Windows Security Events alone cannot surface
- **Multi-stage incident correlation** — chain T1059 → T1136 as a multi-step incident to simulate a realistic attack sequence
- **Cost monitoring** — set up Azure Monitor budget alerts to track ingestion costs at scale

---

## Certifications This Project Maps To

| Exam | Name | Relevance |
|---|---|---|
| SC-200 | Microsoft Security Operations Analyst | Core — Sentinel, KQL, Defender XDR are primary exam domains |
| AZ-900 | Azure Fundamentals | Azure portal, resource groups, Arc, Monitor |
| SC-900 | Microsoft Security Fundamentals | Sentinel overview, Defender suite, zero trust |
| CySA+ | CompTIA Cybersecurity Analyst | Threat detection, log analysis, incident response |

---

## Related Projects

- [Active Directory Attack & Defence Lab](../AD-Lab) — Splunk, Sysmon, Hydra brute force simulation (prerequisite lab)

---

*Part of a cybersecurity portfolio covering EDR, SOAR, cloud SIEM, threat intelligence, deception technology, and vulnerability management.*
