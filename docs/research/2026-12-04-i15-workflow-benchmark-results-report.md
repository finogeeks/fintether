# I15 results report: workflow benchmark against alternatives

**Plan ID:** I15  
**Issue:** [finogeeks/fintether#24](https://github.com/finogeeks/fintether/issues/24)  
**Protocol:** [Study protocol](2026-12-04-i15-workflow-benchmark-study-protocol.md)  
**Status:** Outline only. **No measurements have been recorded.** Do not cite numbers from this file until a measurement round fills them in.

This document is the linked results report required by issue #24. All tables use placeholders (`—`) or explicit `TBD` until traceable run logs exist.

## 1 Executive summary

| Field | Value |
| --- | --- |
| Measurement round ID | TBD |
| Round dates (UTC) | TBD |
| FinTether version(s) tested | TBD |
| Recommendation | **TBD** — choose one after analysis: retain / narrow / defer / reject (per requirement or workflow area) |

**Narrative (TBD):** One paragraph summarizing incremental value vs alternatives, keyed to metrics M1–M7, without market-size claims.

## 2 Sample and limitations

### 2.1 Enrolled participants

| Segment ID | Description | Target N (plan) | Enrolled N | Completed all arms |
| --- | --- | --- | --- | --- |
| S1 | Developer away from desk | TBD | — | — |
| S2 | Small-team operator | TBD | — | — |
| S3 | SSH self-assembler | TBD | — | — |
| S4 | Claude Remote Control user | TBD | — | — |
| S5 | Two-identity read-only pilot | TBD | — | — |

### 2.2 Documented limitations

Copy forward from protocol §2.1 and add round-specific notes:

- Volunteer bias: TBD observation
- Skewed segments: TBD
- Dropped arms (why): TBD
- Version or network incidents affecting fair compare: TBD

**Do not** infer population prevalence or market size from this sample or from HN/Reddit post counts.

## 3 Environment and version record

| Run ID | Gateway tag | Device OS/arch | MCP client / RC version | SSH stack | Network notes |
| --- | --- | --- | --- | --- | --- |
| — | — | — | — | — | — |

## 4 Task outcomes (all attempts)

Include **success**, **failed**, **incomplete**, **not_attempted**, and **not_capable** rows.

### 4.1 Task × arm matrix

| Task ID | Arm A FinTether | Arm B Claude RC | Arm C SSH/Tailscale | Arm D Cloud VM | Notes |
| --- | --- | --- | --- | --- | --- |
| T1 Fresh read | — | — | — | — | |
| T2 Approved tool | — | — | — | — | |
| T3 Interruption | — | — | — | — | |
| T4 First real task | — | — | — | — | |
| T5 Artifact delivery | — | — | — | — | |
| T6 Approval sample | — | — | — | — | |

### 4.2 Per-attempt log index

| Attempt ID | Participant anon ID | Task | Arm | Outcome | Start (UTC) | End (UTC) | Log reference |
| --- | --- | --- | --- | --- | --- | --- | --- |
| — | — | — | — | — | — | — | — |

Store raw logs outside the public repo if they contain sensitive paths; reference by ID only.

## 5 Metrics (study plan definitions applied)

Definitions: [protocol §7](2026-12-04-i15-workflow-benchmark-study-protocol.md#7-measurement-definitions-study-plan).

| Metric | Arm A | Arm B | Arm C | Notes |
| --- | --- | --- | --- | --- |
| M1 Time to first success (median, n) | — | — | — | Include failed runs in n |
| M2 Assistance (count / rate) | — | — | — | |
| M3 Approval events per task | — | — | — | N/A where no approval UI |
| M4 Interruption recovery time | — | — | — | |
| M5 Status accuracy (snapshots) | — | — | — | |
| M6 Artifact digest match rate | — | — | — | |
| M7 S3 incremental value | — | — | — | Qualitative + M1 |

## 6 Fair-comparison and deployment differences

Summarize per [protocol §8](2026-12-04-i15-workflow-benchmark-study-protocol.md#8-account-deployment-security-and-network-differences).

| Run ID | Factor | Effect on comparison |
| --- | --- | --- |
| — | — | — |

### 6.1 Alternatives that could not perform a task

| Task | Arm | Reason | Deployment variant tried (if any) |
| --- | --- | --- | --- |
| — | — | — | — |

### 6.2 Fault injections

| Injection ID | Observed behavior | Product vs network attribution |
| --- | --- | --- |
| I-F1 | — | — |
| I-F2 | — | — |
| I-F3 | — | — |

## 7 Interview synthesis (when conducted)

**Status:** Not conducted as part of protocol publication.

| Code | Expressed interest (count) | Observed behavior (count) | Notes |
| --- | --- | --- | --- |
| Task frequency | — | — | |
| Failure cost | — | — | |
| Workarounds | — | — | |
| Infrastructure willingness | — | — | |
| Payer | — | — | |
| Budget (stated WTP) | — | — | Not revenue forecast |
| Post-trial continued use | — | — | Behavioral |

Separate columns for **stated** vs **observed** willingness to pay or operate infrastructure.

## 8 Traceable observations → requirements

Map observations to demand-research requirements (R01–R16) without upgrading priority without evidence.

| Req ID | Observation summary (cite attempt IDs) | Suggested action |
| --- | --- | --- |
| R01 | TBD | retain / narrow / defer / reject |
| R02 | TBD | |
| R03 | TBD | |
| R04 | TBD | |
| R05 | TBD | |
| R06 | TBD | |
| Other | TBD | |

## 9 Recommendation

**Overall (TBD):** retain / narrow / defer / reject

| Area | Recommendation | Evidence refs |
| --- | --- | --- |
| Core positioning vs Claude Remote Control | TBD | Attempt IDs |
| Core positioning vs SSH/Tailscale stack | TBD | |
| Pilot workflows (6.1, 6.2 from demand research) | TBD | |
| Deferrals (e.g. multi-machine orchestration) | TBD | |

## 10 Addenda

| Date | Change |
| --- | --- |
| 2026-12-04 | Initial outline published with study protocol (no measurements) |