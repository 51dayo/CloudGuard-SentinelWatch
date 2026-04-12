# Technical Lab Report
## CloudGuard-SentinelWatch — Microsoft Sentinel Threat Detection Lab

---

| Field | Detail |
|---|---|
| **Project** | CloudGuard-SentinelWatch |
| **Author** | Benjamin |
| **Date** | April 2026 |
| **Classification** | Portfolio — Public |
| **Status** | Completed |
| **Lab Duration** | ~12 hours |

---

## 1. Executive Summary

This report documents the end-to-end implementation of a cloud-native threat detection pipeline using Microsoft Sentinel as the central SIEM. The lab extended an existing on-premises Active Directory environment by onboarding two domain-joined Windows endpoints to Azure via Azure Arc, configuring log ingestion through the Windows Security Events data connector, simulating adversary behaviour using Atomic Red Team, authoring KQL-based detection rules, and delivering a workbook dashboard for security event visualisation.

Two MITRE ATT&CK techniques were successfully simulated (T1059.001 and T1136.001), detected with custom KQL analytics rules, and automatically surfaced as incidents in Microsoft Sentinel — demonstrating a complete detection engineering lifecycle from telemetry to actionable alert.

---

## 2. Objectives

| Objective | Outcome |
|---|---|
| Onboard on-premises VMs to Azure using Azure Arc | Completed |
| Deploy Azure Monitor Agent to both endpoints | Completed |
| Configure Windows Security Events data connector | Completed |
| Validate log ingestion into Sentinel | Completed |
| Simulate two MITRE ATT&CK techniques via Atomic Red Team | Completed |
| Author KQL detection rules for each technique | Completed |
| Deploy analytics rules with automated incident creation | Completed |
| Build a Sentinel workbook for visual analysis | Completed |

---

## 3. Environment

### 3.1 Infrastructure

| Component | Specification |
|---|---|
| Hypervisor | VMware Workstation (local) |
| Endpoint 1 | Windows Server 2022 — Active Directory Domain Controller |
| Endpoint 2 | Windows 10/11 — Domain-joined client workstation |
| Domain | Previously configured Active Directory domain |
| Cloud platform | Microsoft Azure (free tier) |
| Region | [Your Azure region] |

### 3.2 Pre-existing Configuration

Both endpoints carried the following configuration from the preceding Active Directory lab:

- **Sysmon** — installed and configured with the SwiftOnSecurity ruleset on both machines
- **Atomic Red Team** — PowerShell module installed on both machines
- **Active Directory** — fully configured domain with Server as DC and Client as member workstation

### 3.3 Tools & Technologies

| Tool | Role |
|---|---|
| Microsoft Azure Arc | Hybrid machine onboarding for on-prem VMs |
| Azure Monitor Agent (AMA) | Log forwarding agent deployed to VMs |
| Microsoft Sentinel | Cloud SIEM — central detection and incident platform |
| Log Analytics Workspace | Backend data store for all ingested logs |
| Windows Security Events connector | Data connector for Windows audit log ingestion |
| Data Collection Rule (DCR) | Scoped log collection targeting specific VMs |
| Atomic Red Team | Adversary simulation framework (MITRE ATT&CK aligned) |
| KQL | Query language for detections, hunting, and workbooks |
| Sentinel Workbooks | Built-in dashboarding for security visualisation |

---

## 4. Implementation

### 4.1 Phase 1 — Azure Arc Onboarding

**Objective:** Register on-premises domain-joined machines as Azure resources to enable centralised agent management.

**Rationale for Azure Arc:**
Standard Azure Monitor Agent deployment through the Azure portal assumes the target machine is an Azure VM. For on-premises machines — even those joined to a corporate domain — the agent cannot be centrally deployed without first establishing an Azure identity for each machine. Azure Arc resolves this by installing a lightweight agent on each VM that registers it in Azure Resource Manager, making it appear as an Azure resource despite running locally in VMware.

**Procedure:**

1. In the Azure portal, navigated to **Azure Arc > Machines > Add/Create > Add a machine**
2. Selected the single server onboarding method and generated an onboarding script
3. Ran the PowerShell script on the **Windows Server** (Domain Controller) as Administrator:

```powershell
# Arc onboarding — run as Administrator on each machine
Set-ExecutionPolicy Bypass -Scope Process -Force
.\OnboardingScript.ps1
```

4. Repeated the process for the **Windows Client**
5. Authenticated to Azure when prompted (device code flow)
6. Confirmed both machines appeared under **Azure Arc > Servers** with status: **Connected**

**Validation:**
Both machines showed a green Connected status in Azure Arc. The Azure resource group now contained two Arc-enabled server resources corresponding to the domain-joined VMs.

---

### 4.2 Phase 2 — Sentinel Workspace & Data Connector

**Objective:** Create the Sentinel SIEM workspace and establish a log ingestion pipeline from both endpoints.

**Procedure:**

**Step 1 — Log Analytics Workspace**
- Created a new Log Analytics Workspace in the Azure portal
- Named the workspace and assigned it to the project resource group

**Step 2 — Enable Microsoft Sentinel**
- Navigated to Microsoft Sentinel > Add
- Selected the Log Analytics Workspace created above
- Sentinel was provisioned within ~2 minutes

**Step 3 — Content Hub installation**
- Navigated to **Sentinel > Content Hub**
- Searched for and installed the **Windows Security Events** solution
- This solution installs the data connector, analytics rule templates, and workbook templates

**Step 4 — Data connector configuration**
- Opened the **Windows Security Events via AMA** connector page
- Created a new **Data Collection Rule (DCR)**:
  - Named the rule `sentinel-lab-dcr`
  - Added both Azure Arc-registered VMs as resources (Windows Server and Windows Client)
  - Selected **Common** event tier (covers logon, process creation, account changes, privilege use)
- The DCR automatically triggered AMA installation on both machines via Azure Arc

**Step 5 — Validation**
- Waited approximately 10 minutes for agent installation and initial data flow
- Ran the following KQL query in **Sentinel > Logs**:

```kql
SecurityEvent
| summarize Count = count() by Computer
| sort by Count desc
```

Both machine names appeared in the results, confirming successful log ingestion from both endpoints.

**Sysmon note:**
Sysmon was already running on both machines from the previous AD lab. Sysmon logs are written to the Windows Event Log channel `Microsoft-Windows-Sysmon/Operational` and are captured by AMA as part of the Windows Event Log collection. These events appear in the `Event` table in Sentinel and are available for advanced detections without any additional connector configuration.

---

### 4.3 Phase 3 — Attack Simulation

**Objective:** Generate realistic adversary telemetry by executing controlled MITRE ATT&CK techniques on the Windows Client.

**Simulation target:** Windows Client (domain-joined workstation)

**Technique 1 — T1059.001: PowerShell**

PowerShell is one of the most commonly abused tools in adversary operations — used for payload execution, lateral movement, and defence evasion. Attackers frequently use flags like `-EncodedCommand` to base64-encode payloads and bypass script-block logging.

```powershell
# Executed on Windows Client — PowerShell (Administrator)
Invoke-AtomicTest T1059.001
```

**Expected log evidence:**
- Event ID 4688 (Process Creation) with `powershell.exe` in the process name
- CommandLine field containing encoded or obfuscated arguments
- Visible in the `SecurityEvent` table in Sentinel

**Technique 2 — T1136.001: Create Local Account**

Attackers create local user accounts as a persistence mechanism — ensuring continued access even if their initial foothold (e.g., a stolen domain credential) is revoked. On a domain-joined machine, a local account can be used to log in even when the machine is offline or the domain trust is broken.

```powershell
# Executed on Windows Client — PowerShell (Administrator)
Invoke-AtomicTest T1136.001
```

**Expected log evidence:**
- Event ID 4720 (User Account Created) in the `SecurityEvent` table
- `SubjectUserName` showing the account that ran the command
- `TargetUserName` showing the newly created account name

**Observation:**
Both simulations completed successfully. Log events for both techniques appeared in Sentinel within 3–5 minutes of execution, confirming the telemetry pipeline was operating correctly end-to-end.

---

### 4.4 Phase 4 — KQL Detection Rules

**Objective:** Author detection queries for each simulated technique and deploy them as automated Sentinel analytics rules.

All queries were first validated interactively in **Sentinel > Logs** against real event data before being promoted to analytics rules.

---

#### Detection Rule 1 — T1059.001: Suspicious PowerShell Execution

**Logic:** Searches for process creation events (Event ID 4688) where PowerShell was invoked with known attacker-favoured flags. The `has_any` operator efficiently matches any of the listed strings against the CommandLine field.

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

**True positive validation:** Query returned results matching the Atomic Red Team execution, showing the PowerShell command line and the computer it ran on.

**False positive considerations:**
- Legitimate administrative scripts may use `-EncodedCommand` — scope by excluding known admin accounts or machines if noise is high
- Add `| where Account !in ("known-admin-account")` to reduce noise in production

---

#### Detection Rule 2 — T1136.001: New Local Account Created

**Logic:** Targets Event ID 4720 (user account creation) and filters out machine accounts (which end with `$`) to focus on human user accounts. Machine account creation is normal in AD environments; human account creation at odd hours or from unexpected machines is not.

```kql
SecurityEvent
| where EventID == 4720
| where TargetUserName !endswith "$"
| project TimeGenerated, Computer, SubjectUserName,
          TargetUserName, Activity
| sort by TimeGenerated desc
```

**True positive validation:** Query returned the account created by the T1136.001 atomic test, showing the computer, the account that ran the command, and the new account name.

**False positive considerations:**
- Legitimate IT operations may create local accounts — enrich with CMDB data or known service account naming conventions to filter
- Add time-of-day filter `| where hourofday(TimeGenerated) !between (8 .. 18)` to flag off-hours creations

---

#### Analytics Rule Configuration

Both queries were deployed as **Scheduled Analytics Rules** in Sentinel with the following settings:

| Setting | Value |
|---|---|
| Rule type | Scheduled query rule |
| Run frequency | Every 5 hours |
| Lookback window | Last 5 hours |
| Alert threshold | Greater than 0 results |
| Incident creation | Enabled |
| Alert grouping | Group all alerts into a single incident |
| MITRE tactic — Rule 1 | Execution |
| MITRE technique — Rule 1 | T1059.001 |
| MITRE tactic — Rule 2 | Persistence |
| MITRE technique — Rule 2 | T1136.001 |
| Severity | Medium |

Upon deployment, both rules fired incidents automatically based on the existing event data in the workspace, confirming end-to-end functionality from telemetry to incident.

---

### 4.5 Phase 5 — Sentinel Workbook

**Objective:** Build a visual dashboard to support ongoing monitoring and analysis of security events across both endpoints.

A custom Sentinel Workbook was created under **Sentinel > Workbooks > Add workbook**. The following tiles were configured:

| Tile | Chart type | Data |
|---|---|---|
| Security events over time | Line chart | SecurityEvent \| bin by hour |
| Failed logons by account | Bar chart | EventID 4625 grouped by Account |
| New accounts created | Table | EventID 4720 |
| Suspicious PowerShell commands | Table | EventID 4688 + CommandLine filter |
| Incidents by severity | Pie chart | SecurityIncident table |
| Event volume by computer | Bar chart | SecurityEvent grouped by Computer |

The workbook provides a single-pane view for triaging alerts, identifying affected machines, and reviewing raw event context alongside Sentinel incident data.

---

## 5. Results

### 5.1 Detection Outcomes

| Technique | Simulated | Event Generated | KQL Alert Fired | Incident Created |
|---|---|---|---|---|
| T1059.001 — PowerShell | Yes | Yes (EventID 4688) | Yes | Yes |
| T1136.001 — Local Account | Yes | Yes (EventID 4720) | Yes | Yes |

### 5.2 Log Ingestion Summary

| Source | Sentinel Table | Status |
|---|---|---|
| Windows Server — Security Events | SecurityEvent | Active |
| Windows Client — Security Events | SecurityEvent | Active |
| Windows Server — Sysmon | Event | Active |
| Windows Client — Sysmon | Event | Active |

### 5.3 Key Observations

- **Azure Arc onboarding** is essential for managing on-premises VMs through Azure — without it, the AMA agent cannot be centrally deployed or managed from the portal
- **AMA + DCR architecture** replaces the legacy Log Analytics Agent (MMA) and provides more granular, policy-driven control over what events are collected from which machines
- **KQL** is highly expressive for detection — the `has_any` operator, `project` for field selection, and `bin` for time-bucketing are immediately practical skills for SOC work
- **Sysmon telemetry** enriches detections beyond what Windows Security Events alone can provide — particularly for process lineage, hashes, and network connections — though no Sysmon-specific rules were deployed in this phase (noted as a future improvement)
- The **5-hour rule frequency** is appropriate for a lab environment; production rules targeting high-risk techniques like T1059 would typically run every 5 minutes

---

## 6. Challenges & Resolutions

| Challenge | Resolution |
|---|---|
| Azure Arc onboarding requires Azure AD authentication on domain-joined machines | Used device code authentication flow — opened browser, entered the device code displayed in PowerShell, and authenticated with Azure account |
| AMA agent installation delay after DCR creation | Waited 10–15 minutes and refreshed the connector status page — agent installation is asynchronous and triggers via Arc |
| No events visible immediately after connector setup | Confirmed DCR was correctly pointing to both Arc machines; events appeared after ~10 minutes once AMA initialised |
| T1059.001 atomic test generates many events quickly | Time-scoped the validation KQL query to the last 30 minutes to isolate simulation events from baseline noise |
| Encountered issue ingesting sysmon logs in log analytics | Installed the Windows Forwarded Events Connector and used the WindowsEvent table |

---

## 7. Gaps & Recommended Improvements

| Gap | Recommended Action |
|---|---|
| No automated response | Integrate Logic Apps or Shuffle SOAR to trigger playbooks on incident creation (e.g., disable the user account created by T1136) |
| Limited technique coverage | Add detections for T1110 (brute force — using existing Hydra attack data from AD lab), T1003 (credential dumping), and T1547 (registry persistence) |
| No threat intelligence enrichment | Enable Microsoft Threat Intelligence connector to auto-enrich alerts with known malicious IP/domain context |
| Sysmon rules not deployed | Write KQL detections against the Event table for Sysmon Event IDs 1 (process + hash), 3 (network connection), and 8 (process injection) |
| Rule frequency not production-tuned | Reduce analytics rule frequency to 5 minutes for high-severity techniques in any production deployment |
| No entity behaviour analytics | Enable Microsoft Sentinel UEBA to baseline normal user behaviour and surface anomalies that rule-based detections miss |

---

## 8. MITRE ATT&CK Coverage Summary

| Tactic | Technique | ID | Detection Method | Status |
|---|---|---|---|---|
| Execution | PowerShell | T1059.001 | KQL — EventID 4688 + CommandLine | Deployed |
| Persistence | Create Local Account | T1136.001 | KQL — EventID 4720 | Deployed |
| Credential Access | Brute Force | T1110 | KQL — EventID 4625 (available, not deployed) | Recommended |
| Credential Access | LSASS Memory | T1003.001 | Sysmon EventID 10 (not deployed) | Recommended |
| Persistence | Registry Run Keys | T1547.001 | Sysmon EventID 13 (not deployed) | Recommended |

---

## 9. Lessons Learned

- **Hybrid cloud architecture is the real enterprise standard** — most SOC environments are not 100% cloud-native. Azure Arc + AMA is the current Microsoft-recommended approach for extending Sentinel to on-premises assets, and this lab directly reflects that reality.

- **Detection engineering is iterative** — the first version of a KQL rule is rarely the best version. Testing against real simulation data and refining threshold, scope, and entity enrichment is what separates production-quality rules from basic queries.

- **Log volume is a cost and noise factor** — the Common event tier was selected deliberately. Collecting All events would significantly increase log volume and cost, and most of the additional events would not contribute to the detection goals of this lab.

- **Documenting the "why" matters as much as the "how"** — understanding why Azure Arc is needed for on-prem onboarding, or why `!endswith "$"` is added to the account creation query, is what demonstrates analytical depth rather than just tool familiarity.

---

## 10. References

| Resource | URL |
|---|---|
| Microsoft Sentinel documentation | https://learn.microsoft.com/en-us/azure/sentinel/ |
| Azure Arc overview | https://learn.microsoft.com/en-us/azure/azure-arc/ |
| Azure Monitor Agent | https://learn.microsoft.com/en-us/azure/azure-monitor/agents/azure-monitor-agent-overview |
| Atomic Red Team | https://github.com/redcanaryco/atomic-red-team |
| MITRE ATT&CK | https://attack.mitre.org |
| KQL reference | https://learn.microsoft.com/en-us/azure/data-explorer/kusto/query/ |
| Sysmon | https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon |
| Ingesting Sysmon log | https://jeffreyappel.nl/deploy-sysmon-and-collect-data-with-sentinel-and-the-ama-agent/ |

---

*CloudGuard-SentinelWatch — Cybersecurity Portfolio Project*
*Benjamin — April 2026*
