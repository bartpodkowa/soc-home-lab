# Microsoft Sentinel SOC home lab

## What I built
Azure Windows Server VM -> Azure Monitor Agent -> Log Analytics workspace -> Microsoft Sentinel (Defender portal).

I stood up a Windows Server 2025 VM in Azure, sent its Security event log to a Log Analytics workspace with the Azure Monitor Agent, enabled Microsoft Sentinel, wrote three KQL detection rules, ran simulated attacks against the VM, then triaged, contained, closed and documented the resulting incidents. Everything was built in one day on an Azure free account. The VM has since been deleted; the workspace is kept for KQL practice.

## Detections (mapped to MITRE ATT&CK)
| Rule | Technique | Event IDs | Severity | Schedule |
|---|---|---|---|---|
| Brute force: 5+ failed logons on one account | T1110 | 4625 | Medium | every 5 min, 1 h lookback |
| User added to local Administrators | T1136.001 | 4720, 4732 | High | every 1 h, 1 h lookback |
| Encoded PowerShell command | T1059.001 | 4688 | Medium | every 5 min, 1 h lookback |

Queries are in [`kql/`](kql) and the exported rules are in [`rules/exported-rules.json`](rules/exported-rules.json).

## Investigation
Each rule was triggered by a simulated attack on the lab VM and produced a Sentinel incident, which I triaged, scoped, classified (Benign Positive, Security Testing) and closed with a note.

The full worked example is the backdoor admin account: [`reports/incident-report-backdoor-admin.md`](reports/incident-report-backdoor-admin.md). In short: alert, ownership check, timeline query, impact check (the account never logged on: no 4624, host shows "Last logon: Never"), containment (removed from Administrators, disabled; confirmed by events 4733 and 4725), report and tuning idea.

Screenshots are in [`screenshots/`](screenshots), named by lab step. Highlights:
- Events arriving: `step-58`, `step-63`, `step-64`, `step-69`, `step-72`
- Rules and ATT&CK coverage: `step-75`, `step-77`
- Incidents: `step-76`, `step-92`, `step-95`
- Containment: `step-93`

## What broke and how I fixed it
- **Defender sign-in directory error** when connecting Sentinel. Worked around it by enabling the Windows Security Events content from Azure portal > Sentinel > Content hub.
- **VM size/region:** the suggested small size was not offered. West US 3 with a D-series v7 size worked. The default image was Ubuntu, so I switched it to Windows Server.
- **RDP exposure:** I locked the NSG to a single source (my own IP) instead of opening 3389 to the internet.
- **Rule query editor rendered blank** in the Defender analytics wizard. I used the "View query results" panel and the Azure Logs page to test queries instead.
- **Entity mapping:** "Add" stayed greyed out until the query validated; Host is a separate entity from Account.
- **Rule 2 schedule:** I built it to run hourly, so the alert lagged the change by about 23 minutes. I noted that a High severity persistence rule should run every 5 minutes.
- **Duplicate incidents:** rules that run every 5 minutes over a 1 hour lookback raise repeat incidents for the same events (I closed one per rule and left the rest as-is).
- **Cost page:** Azure Cost analysis would not load during an Azure service issue, so cost evidence is the credits page (`step-97`).

## What I'd add next
- Entity mapping on rules 1 and 3 (only rule 2 has it).
- Tune rule 2: exclude an approved provisioning account and raise severity only outside working hours.
- Group duplicate alerts into one incident.
- Faster containment: automate disabling the account with a Sentinel playbook.
- More KQL practice on the retained workspace (joins, hunting queries).

## Notes
- IPs are blacked out in screenshots; the lab VM no longer exists.
- Part A of the guide (practice on the demo data) was skipped; the KQL practice here is on my own logs (`step-19`).
