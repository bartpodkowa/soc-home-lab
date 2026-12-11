# Incident Report: Backdoor local administrator account

**Incident:** Sentinel/Defender case ID 6 (Incident ID 7), "LAB - User added to local Administrators"
**Severity:** High
**Status:** Closed, Benign Positive (Security Testing)
**Host:** vm-soc-win01 (Windows Server 2025, lab VM)
**Analyst:** Bart

## Detected by
Scheduled analytics rule `LAB - User added to local Administrators` (Microsoft Sentinel, runs every 1 hour, 1 hour lookback). It queries `SecurityEvent` for EventID 4732 where the target group is Administrators.

## MITRE ATT&CK
Persistence: T1136.001 Create Account: Local Account.

## Timeline (UTC, 11 Dec 2026)
| Time | Event |
|---|---|
| 15:56:15 | Local account `helpdesk.backup` created (EventID 4720) by `labadmin` |
| 15:56:18 | `helpdesk.backup` added to local Administrators (EventID 4732) by `labadmin` |
| 16:19 | Incident created from the rule alert |
| 22:12:10 | `helpdesk.backup` removed from Administrators (EventID 4733) by `labadmin` |
| 22:12:22 | `helpdesk.backup` disabled (EventID 4725) by `labadmin` |

## Investigation
- The attack graph links `labadmin` and `vm-soc-win01` only. No other accounts or hosts were involved.
- The account name `helpdesk.backup` is built to look like routine IT housekeeping, which is typical of a backdoor account.
- Both the creation and the privilege change were performed by `labadmin`, the lab's own admin account, as a planned simulation.
- On the host, `net user helpdesk.backup` shows Last logon: Never. The account was never used to sign in.
- Verdict: authorised security test (simulated backdoor admin account).

## Impact
None. The account had Administrator rights for about 6 hours 16 minutes, but it never logged on. No other systems were affected. This was an isolated lab VM.

## Containment
1. Removed `helpdesk.backup` from the Administrators group (`net localgroup Administrators helpdesk.backup /delete`).
2. Disabled the account (`net user helpdesk.backup /active:no`).
3. Confirmed: Account active: No, group membership Users only.

## Lessons and tuning
- Detection worked, but slowly: the incident appeared about 23 minutes after the change (15:56 to 16:19). The rule is scheduled to run every 1 hour (lookback 1 hour), so an alert can lag by up to an hour. For a High severity persistence rule, run it every 5 minutes.
- Containment took about 6 hours, far too long for a High severity alert. In production, aim for minutes. A playbook that disables the account automatically would cut this.
- Tuning idea: the rule fires on every admin group change, so exclude changes made by an approved provisioning account, and raise severity only for changes made outside working hours. This reduces false positives without losing real backdoors.
- Gap: entity mapping is configured on this rule only. Rules 1 and 3 should get it too, so incidents link to the right accounts and hosts.
