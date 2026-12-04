# I15 study protocol: benchmark target workflows against alternatives

**Plan ID:** I15  
**Issue:** [finogeeks/fintether#24](https://github.com/finogeeks/fintether/issues/24)  
**Status:** Study plan only. No participant observations, timed runs, or interview transcripts are included in this document.  
**Prepared:** 2026-12-04 (UTC)  
**Sources:** [HN and Reddit demand research](2026-12-03-hn-reddit-demand-research.md), [source notes](2026-12-03-hn-reddit-sources.md), [initial workflows](2026-12-03-hn-reddit-demand-research.md#6-initial-workflows-to-validate), [proposed pilot metrics](2026-12-03-hn-reddit-demand-research.md#71-pilot-metrics)

Public discussion establishes pain points around remote access, live files, and reliability, but does not show whether FinTether offers enough incremental value over official remote control, SSH/Tailscale/tmux/Mosh, or other products. It also does not establish task frequency, operating preferences, or willingness to pay. This protocol defines how to answer those questions with traceable observations. **Treat every metric table below as a study plan until values are recorded in the [results report skeleton](2026-12-04-i15-workflow-benchmark-results-report.md).**

Linked deliverable after execution: [I15 results report (outline)](2026-12-04-i15-workflow-benchmark-results-report.md).

## 1 Objectives and non-goals

### 1.1 Objectives

1. Compare representative workflows that depend on **existing local resources** (uncommitted files, pre-approved tools, local environment) across FinTether and feasible alternatives.
2. Measure setup burden, time to first successful task, assistance required, approval burden, interruption recovery, status accuracy, and delivery of the correct artifact/version.
3. Record **failed and incomplete attempts**, not only successes.
4. Document conditions that prevent a fair apples-to-apples comparison.
5. Collect interview evidence (separate instrument) on frequency, failure cost, workarounds, infrastructure willingness, payer, and budget—then **separate expressed interest from observed use or willingness to pay**.

### 1.2 Non-goals

- Deriving market size from forum post counts or candidate catalog sizes.
- Treating launch posts or repository descriptions as hands-on benchmark scores without a recorded run.
- Replacing product implementation work tracked in issues I01–I06 (those inform a **follow-up** measurement round; they do not block publishing or executing this protocol).
- Conducting interviews inside this repository change (instrument only).

## 2 Participant and segment selection

Segments align with evidence in the demand research (help requests, usage reports, objections). Recruitment is out of scope for this document; selection rules apply once recruitment begins.

| Segment ID | Description | Inclusion signals | Exclusion or caution |
| --- | --- | --- | --- |
| S1 | Individual developer, phone or secondary device away from desk | Has an existing local dev or automation setup; wants short tasks on original machine | Full-time phone-only coding preference (screen-strain objections in research) |
| S2 | Small-team operator / IT-style admin | Needs existing business folder or scripts on one stationary host | Enterprise procurement not validated in research |
| S3 | Experienced self-assembler | Already uses SSH + Tailscale + tmux or Mosh | Required for **incremental-value** comparison; not FinTether’s only target |
| S4 | Claude subscriber evaluating official Remote Control | Active Claude Code on supported plan | FinTether arm uses MCP + gateway; different agent stack by design |
| S5 | Design-partner pilot (two identities, read-only shared directory) | Matches [workflow 6.2](2026-12-03-hn-reddit-demand-research.md#62-two-people-sharing-read-only-access-to-a-live-business-directory) | Single anecdotal request in research—small N by design |

### 2.1 Sample limitations (document in every results table)

- **Volunteer bias:** Participants willing to run a benchmark may over-index on pain or curiosity.
- **Skill bias:** S3 participants may complete SSH arms faster regardless of product quality.
- **Account and plan lock-in:** S4 requires an eligible Claude plan; that is not universal across segments.
- **Hardware:** Apple silicon Mac device path vs Linux-only scripted path in [first-task.md](../first-task.md)—document which path each run used.
- **No population denominator:** HN/Reddit research explicitly lacks one; benchmark N does not extrapolate to “market share.”
- **Minimum reporting:** Publish actual enrolled N per segment; do not imply statistical significance below agreed thresholds (to be set in results report before analysis).

## 3 Supported environment and client versions

Pin versions at the start of each measurement round. Re-baseline if gateway, device daemon, or primary client changes materially.

| Component | Baseline pin (study plan) | Recording requirement |
| --- | --- | --- |
| FinTether gateway + owner web | Release tag recorded in run log (e.g. **v0.1.1** or later tag used for the round) | `git describe` or release URL + `SHA256SUMS` verification note |
| FinTether device daemon (`fintetherd`) | Same tag as gateway unless study arm explicitly tests skew | Device OS, architecture (`uname -a`), data-dir layout |
| Gateway host OS | Linux x86_64 or arm64 per [first-task.md](../first-task.md) | Kernel version, TLS mode (public CA vs test CA) |
| Device OS | Documented manual path: **macOS Apple silicon**; scripted path: **Linux x86_64** | `sw_vers` / `uname` as applicable |
| MCP client (FinTether arm) | **Cursor** desktop or Cursor CLI version recorded; scripted OAuth client runs noted separately | Client version string; not conflated with Cursor-only UX |
| Claude Remote Control arm | Claude Code Remote Control per [official docs](https://code.claude.com/docs/en/remote-control); plan tier recorded | Doc revision date checked; client app versions |
| SSH arm | OpenSSH version, Tailscale version (if used), tmux **or** Mosh version | Whether Mosh was used vs plain SSH |
| Network | Record NAT, captive portal, mobile LTE vs Wi‑Fi for phone legs | Prevent silent conflation of network and product failure |

**Round structure (study plan):** Run **baseline** on the then-current build, then optional **follow-up** after onboarding/reliability improvements from I01–I06 land, using the **same fixtures and task scripts** where possible.

## 4 Comparison arms (feasible alternatives)

Each arm attempts the **same task intents**. When an arm cannot perform a task, record **N/A with reason** and any **deployment variant** required (e.g. cloud VM instead of original machine).

| Arm | What it represents | When it is in scope | Fair-comparison caveats |
| --- | --- | --- | --- |
| A — FinTether | MCP agent (anywhere) → self-hosted gateway → bounded tools on enrolled device | Always for I15 | Requires gateway, domain/TLS, pairing, OAuth grants |
| B — Claude Code Remote Control | Official remote session to Claude Code on the host | S4; host runs Claude Code | Agent must be Claude Code on machine; not arbitrary MCP client |
| C — SSH + Tailscale (+ tmux or Mosh) | User-assembled remote shell / persistent session | S1, S3 | No built-in MCP tool grants; human or manual CLI for “tool” steps |
| D — Always-on cloud VM / Codespaces-style | Task entirely off original machine | Optional contrast for tasks that **do not** need local resources | **Different deployment**—use only in “cloud-sufficient” control tasks |
| E — Other product (optional) | e.g. HAPI, Omnara, Pulse-class tools per [products table](2026-12-03-hn-reddit-demand-research.md#4-products-and-alternatives) | Only if installed and licensed for participant | Document version; public README ≠ benchmark score |

Record in the results report: for each task × arm, outcome ∈ {success, failed, incomplete, not_attempted, not_capable}.

## 5 Non-sensitive task fixtures

Fixtures must not contain secrets, real customer data, or private hostnames. Use synthetic names and check in fixture definitions under `docs/research/fixtures/i15/` when created for a measurement round (optional directory for a later PR).

### 5.1 Fixture bundle F0 — shared baseline

| Artifact | Purpose | Content (synthetic) |
| --- | --- | --- |
| `hello.txt` | Read freshness | Single line: `fixture-i15-hello-v1` |
| `report-draft.txt` | Post-edit read | Initial line; participant or script appends `EDIT-<timestamp>` locally before remote read |
| `tools/fixture_echo.sh` | Pre-approved local tool | Prints `FIXTURE_TOOL_OK` and exits 0; chmod +x; allowlisted in device policy |
| `artifacts/expected-checksum.txt` | Version delivery check | Known SHA-256 of a generated file committed after workspace run |

### 5.2 Fixture bundle F1 — interruption probe

| Element | Purpose |
| --- | --- |
| Long-running workspace action or shell sleep | Runs ≥ 120s with visible progress |
| Scripted disconnect | Close client network or kill session at T+60s per runbook |
| Post-reconnect inspection | Participant records what status UI shows vs ground truth on host |

Fault injection is **deliberate** and **documented** in the run log (see §8).

## 6 Task catalog (local-resource dependent)

Tasks are ordered for each session but **time-to-first-success** is measured from defined starting points per arm (§7).

| Task ID | Intent | Depends on local resources | Success criteria (all arms where capable) |
| --- | --- | --- | --- |
| T1 | Read freshly edited file | File edited on host **after** session start; not in cloud sync alone | Returned content includes `EDIT-*` line matching host within stated tolerance |
| T2 | Run existing approved tool | `fixture_echo.sh` or equivalent pre-configured MCP/tool route | Output contains `FIXTURE_TOOL_OK`; no ad-hoc install |
| T3 | Recover or inspect after interruption | Long task + disconnect at scripted time | Correct task id/state or honest “unknown”; recovery path documented |
| T4 | First real task (R01-aligned) | Read `hello.txt` + one tool invocation | Matches [first-task journey](../first-task.md) success definition for FinTether arm |
| T5 | Deliver correct artifact/version | Download or display artifact with verifiable SHA-256 | Byte match to expected digest; remote path alone = **incomplete** |
| T6 | Approval burden sample | One write or scoped operation requiring explicit approval | Count prompts; capture whether approval matched executed parameters |

Optional segment tasks (study plan):

- **T7 (S5):** Second identity read-only access to same directory—only if multi-owner features are available for the round.
- **T8 (control):** Same informational goal using only a cloud copy of file (no live edit)—shows when original machine is unnecessary.

## 7 Measurement definitions (study plan)

All timers use UTC timestamps in run logs. Analysts may use screen recordings where permitted by participant consent (not required for protocol publication).

| Metric ID | Definition | Start event | End event | Failure handling |
| --- | --- | --- | --- | --- |
| M1 | Time to first successful task | Arm-specific “user begins setup for this study” (see below) | First task meeting success criteria (T1–T4 as designated for round) | Include aborted runs; median and failure count reported |
| M2 | Assistance needed | Session start | First success or session end | Boolean + count of help requests (human or doc lookup > 2 min) |
| M3 | Approval burden | Task start | Task end | Number of approval UI events; stale/denied approvals noted |
| M4 | Interruption recovery | Inject disconnect | Participant declares done inspecting | Wall time to accurate status or verified recovery |
| M5 | Status accuracy | Snapshot times (T+0, T+60, T+120, post-reconnect) | Compare UI/API status to host ground truth | Score per snapshot: match / misleading / unknown |
| M6 | Correct artifact/version delivery | Artifact request | Verified digest on client | Incomplete if only path returned |
| M7 | Incremental value vs arm C | Qualitative + M1 deltas for S3 | Same tasks | Pre-register “sufficient” threshold in results report |

**Arm-specific M1 start points (study plan):**

- **A FinTether:** Opening owner setup URL or running install script (pre-register which).
- **B Remote Control:** User enables Remote Control on host per docs.
- **C SSH:** SSH key and Tailscale already working **or** include bootstrap—record which; two sub-metrics if needed.

## 8 Account, deployment, security, and network differences

Document these fields for every run. They explain why a comparison is not fair or not attempted.

| Factor | What to record | Why it matters |
| --- | --- | --- |
| Accounts | Claude plan tier; FinTether owner account; Tailscale tailnet | Different payers and feature gates |
| Deployment | Self-hosted gateway vs Anthropic relay vs none | Outbound-only vs third-party control plane |
| Security model | OAuth tool grants + approval vs Claude permission modes vs shell UID | Approval burden and blast radius differ |
| Network | Double NAT, DNS filtering, TLS inspection | Can masquerade as product failure |
| Agent location | Cloud agent vs local Claude Code vs human in SSH | Affects “who runs the model” |
| Data residency | Whether file bytes left the device | FinTether vs chat relay policies |

### 8.1 Deliberate fault injection (non-destructive)

| Injection ID | Action | Expected observation |
| --- | --- | --- |
| I-F1 | Network drop mid-task (T3) | Status and recovery paths |
| I-F2 | Expired or revoked grant mid-session (FinTether arm only, using test grant TTL) | Actionable error vs silent stall |
| I-F3 | Edit file on disk after agent cached path (T1) | Whether client sees fresh content (I06-related) |

No production systems or real credentials in fault runs.

## 9 Session procedure (observational)

1. Consent and segment assignment (S1–S5).
2. Pin versions (§3); complete environment checklist (§8).
3. For each arm assigned to participant: execute tasks T1–T6 in fixed order unless arm is N/A.
4. Log every attempt: start/end, outcome, errors verbatim (redact secrets).
5. After quantitative sessions, optional interview per §10 (not conducted as part of this PR).

Facilitators must not coach past the minimum defined in [first-task.md](../first-task.md) for T4 unless measuring M2 assistance.

## 10 Interview guide (instrument only — do not run here)

Separate **expressed interest** from **observed behavior** in analysis.

| Topic | Example questions | Coding guidance |
| --- | --- | --- |
| Task frequency | How often per week do you need the original machine while away? | Self-report; cross-check with calendar prompt if participant agrees |
| Failure cost | Last time remote access failed, what slipped (time, money, trust)? | Qualitative; not a population rate |
| Existing workarounds | What do you use today (SSH, RC, VM, nothing)? | Map to arms B/C/D |
| Infrastructure willingness | Would you run a gateway, tailnet, always-on host? | Distinguish hobby vs employer-paid |
| Payer | Who pays for Claude, cloud, tailnet, domain? | Record role not employer name in public reports |
| Budget | Acceptable monthly USD/EUR for a solved workflow | **Expressed WTP**; do not treat as revenue forecast |
| Observed WTP | Did participant complete setup without compensation? Renew after trial? | **Behavioral** column separate from interview |

Store transcripts outside public repo if they contain PII; publish aggregated codes in results report.

## 11 Data integrity and reporting rules

1. **No invented numbers** in the results report—use `TBD` or leave tables empty until runs complete.
2. Link each conclusion to run IDs listed in the results report appendix.
3. Report **all** attempts: include `failed` and `incomplete` rows.
4. Do not infer market size from HN hit counts or Reddit search snippets ([research scope](2026-12-03-hn-reddit-demand-research.md#12-coverage-gaps)).
5. Recommendation must cite metrics M1–M7 and interview codes; options: **retain**, **narrow**, **defer**, or **reject** per requirement area (R01–R16 mapping optional).

## 12 Acceptance criteria traceability

| Issue #24 criterion | Protocol section |
| --- | --- |
| Participant/segment, limitations, fixtures, measurements, versions | §2, §3, §5, §7 |
| Local-resource tasks (read edited file, approved tool, interruption) | §6 T1–T3 |
| Compare FinTether vs official RC and SSH/Tailscale/tmux/Mosh; N/A recorded | §4, §6 outcomes |
| Metrics: first success, assistance, approval, recovery, status, artifact; failures reported | §7, §11 |
| Account/deployment/security/network fairness; fixtures; fault injection | §5, §8 |
| Interview guide; separate interest vs WTP | §10 |
| Results report with sample sizes, limitations, observations, recommendation | [Results report outline](2026-12-04-i15-workflow-benchmark-results-report.md) |

## 13 Unfinished until measurement round

- Enrolling participants and executing runs.
- Conducting interviews (§10).
- Hands-on installation benchmarks for HAPI, Omnara, and other alternatives beyond public docs.
- Follow-up round after I01–I06 improvements using identical fixtures.

When observations exist, update the results report only—keep this protocol stable except for version pins or fixture errata noted in an addendum.