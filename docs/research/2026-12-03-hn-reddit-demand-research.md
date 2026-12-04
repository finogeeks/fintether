# FinTether demand research on Hacker News and Reddit

Research window: 2025-12-03 through 2026-12-03. Prepared: 2026-12-03, Asia/Shanghai.

Status: systematic search and focused analysis. **Individual review and summarization of every relevant post from the past year remain incomplete. This is not exhaustive market validation.**

This report helps product and engineering teams prioritize the problems FinTether should solve and understand existing alternatives. The evidence currently favors reliable, bounded access to live files and existing tools on the original machine. First-task success, reliability away from the desk, clear authorization and result delivery take priority over a general mobile IDE or complex agent orchestration across machines.

Supporting materials:

- [80 focused source notes](2026-12-03-hn-reddit-sources.md): individual summaries, product implications and evidence types.
- [Candidate catalog](data/2026-12-03-hn-reddit-candidates.json): rule-based candidates and reading status, including unreviewed records.
- [HN query log](data/2026-12-03-hn-query-log.json): keywords, time ranges, query URLs and returned counts.

## 1 Research scope and evidence

Searches covered cloud or remote agents using local resources: remote control, MCP bridges, tunnels, gateways, authentication, permissions, approvals, credentials, sandboxing, file access and multi-device collaboration. Reddit targets and results included r/mcp, r/MCPservers, r/ClaudeCode, r/ClaudeAI, r/ChatGPTPro, r/ChatGPT, r/selfhosted, r/AI_Agents and r/ObsidianMD. This does not mean that each community was traversed in full.

| Stage | Work completed | Interpretation |
| --- | --- | --- |
| HN search | 29 keyword groups and 81 requests returned 18,920 deduplicated records | Full-text search includes fuzzy matches. Hapi in particular introduced substantial irrelevant content; this is not a demand count |
| HN rule-based screening | 1,301 candidates: 489 related to remote access, gateways or local tools; 812 adjacent security candidates | Rules have false positives, and not every candidate has been manually verified |
| HN retrieval | 580 candidates had item details retrieved; 721 indexed with zero comments retained submission records; 5,046 comment nodes were retrieved | Retrieval is not individual reading. Comments were read selectively, with a few supplementary seed checks |
| Reddit search | 179 deduplicated web-search candidates plus 2 supplementary original posts | Results include old, irrelevant and snippet-only records; there is no population denominator |
| Focused analysis | 80 notes: 35 HN and 45 Reddit | Includes explicitly excluded posts; these are not 80 independent customers or validated needs |

### 1.1 How sources support judgments

1. **Help requests and actual usage reports** identify tasks, blockers and workarounds. Reported failures and outcomes are generally self-reported, not estimates of overall failure rates.
2. **Developer experiences and product launches** identify alternatives and opportunity leads. Claimed user feedback, conversion and benefits are not independently verified simply because the author reports them.
3. **Official documentation and main repositories** establish publicly described positioning and capabilities, rather than hands-on testing or performance comparisons.
4. **Search indexes and rule-based candidates** support discovery. Unread posts, unverified dates and title-only results cannot independently support strong conclusions.

Records are deduplicated by platform post ID. Cross-posts about the same product and duplicate incident reports are considered together. Help requests, launches, usage, objections and resolved issues are distinguished. Popularity, self-promotion and repository stars are not independent user counts or evidence of willingness to pay.

### 1.2 Coverage gaps

- Reddit's public search JSON endpoint returned HTTP 403, preventing paginated enumeration for the year. Web search is ranked and truncated, and date filters are not guaranteed to hold.
- The first date visible in a Reddit result may belong to a comment. Records without independently verified publication dates are marked accordingly and are not used to calculate annual trends.
- HN Algolia returned `exhaustiveNbHits=false`. Keywords also miss semantically related formulations, so HN coverage is not claimed to be exhaustive.
- Not all candidates have been closely read, and not all external links from link submissions have been opened. Search returns, candidates, retrieved content and focused analysis are recorded separately.
- The [ChatGPT-to-local-PC post](https://www.reddit.com/r/ChatGPTPro/comments/1nh4cdb/), cited in an earlier round, was published on 2025-09-14. It is excluded from this annual window, and related cross-posts cannot be counted independently.

## 2 Findings and counterevidence

### 2.1 Continuing existing work away from the desk has demand

Commuting, childcare, household chores and time away from the office appear in multiple discussions. Users often want to start a short task, check logs, answer a key question or inspect a result, rather than code for long periods on a small screen. The [Doom Coding discussion](https://news.ycombinator.com/item?id=46517458) demonstrates existing Tailscale, SSH and terminal combinations. A [phone-work help request](https://www.reddit.com/r/ClaudeCode/comments/1u647zh/) describes a small-business IT administrator wanting remote access to existing local business skills.

Counterevidence matters. In an [Ask HN discussion](https://news.ycombinator.com/item?id=47626628), some prefer log and configuration checks, while others reject the workflow because of screen strain. In a [remote VM discussion](https://www.reddit.com/r/ClaudeCode/comments/1xvc7u6/), some find a VPS or always-on machine sufficient. Distinguish tasks that depend on the original machine's files, tools and signed-in environment from tasks that can run entirely in the cloud.

### 2.2 Reliability belongs in the earliest acceptance criteria

An always-on device does not guarantee progress. The process, connection, account token, approval channel and client state can fail independently. Repeated pain points are being unable to repair the workflow away from the host and believing work is continuing when it is actually waiting for input.

- [Reauthentication request](https://www.reddit.com/r/ClaudeCode/comments/1yanze5/): authentication on the original machine expires while chat still works on the phone.
- [Windows server sessions failing overnight](https://www.reddit.com/r/ClaudeCode/comments/1woqlw6/): new sessions work, but the original session cannot be resumed.
- [Mobile control not taking effect](https://www.reddit.com/r/ClaudeCode/comments/1uax8oz/): output is visible and the client appears connected, but messages and approvals do not take effect.
- [HN remote-control complaint](https://news.ycombinator.com/item?id=47645915): recovery after disconnection is difficult, and generated UI cannot be inspected on the host.

These reports support recoverable state, actionable failure reasons and acknowledgements as core requirements. They do not establish a product-wide failure rate: the [same disconnection discussion](https://www.reddit.com/r/ClaudeCode/comments/1vucm4a/) also includes reports of uninterrupted use for days.

### 2.3 Live files and business tools deserve a separate pilot

In the [shared iCloud folder request](https://www.reddit.com/r/ChatGPTPro/comments/1xgjwub/), two non-developers want their separate ChatGPT accounts to read and edit the same live business files. They already have a scoped MCP bridge but are blocked on account authorization, organization scope, operating conditions and billing questions. The author reports about 200 hours invested in the project overall; this is not verified tunnel-configuration time.

A user discussing [local edits and stale cloud copies](https://www.reddit.com/r/ClaudeAI/comments/1vvoev8/) wants follow-up turns to see local changes immediately. A [device-binding problem](https://www.reddit.com/r/ClaudeAI/comments/1x52qms/) shows how implicitly attaching a conversation to one machine can disrupt an existing workflow.

These scenarios fit FinTether's positioning and are suitable for design-partner pilots. One team's specific problem does not establish a broad enterprise market, and time already invested does not establish a purchasing budget.

### 2.4 Bounded autonomy matters more than another approval button

A [permission request](https://www.reddit.com/r/ClaudeCode/comments/1q3r66r/) explicitly asks to allow work inside the project and block work outside it without disabling protection. The [Armour author's account](https://news.ycombinator.com/item?id=46696348) describes read-only access being insufficient and broad write access being too risky. An [approval-fatigue discussion](https://www.reddit.com/r/AI_Agents/comments/1y3lq3r/) asks for records of the content, parameters and version actually approved, so authorization does not expand silently through habitual use.

A promising form to validate is a task grant bounded by device, directory, tools and expiry. Repeated operations inside that boundary can proceed, while boundary crossings or high-impact operations show exact parameters and diffs for approval. Executable policy should constrain risk decisions instead of relying on the model alone. Approval frequency is not a measure of safety.

### 2.5 Basic connectivity and mobile remote control already have alternatives

Omnara emphasized the original environment and phone control in its [February 2026 launch](https://news.ycombinator.com/item?id=46991591). Its [October post](https://news.ycombinator.com/item?id=50183892) describes durable cloud agents, daemons connecting multiple machines, outbound connections and self-hosting. This directly overlaps FinTether's architecture. [HAPI](https://github.com/tiann/hapi) already covers multiple agents, mobile approvals and remote terminals.

This indicates active supply and a risk of platforms absorbing basic features. Outbound connections, self-hosting, multiple agents and mobile approvals are insufficient differentiators on their own. FinTether needs to demonstrate simpler setup, greater reliability or clearer execution permissions in a specific workflow.

**Clarification (2026-12-04).** The statement above is a messaging warning, not a finding that these products solve the same problem. FinTether overlaps with [Claude Code Remote Control](https://code.claude.com/docs/en/remote-control) on one user story: working with files and tools on a stationary machine while away from it, over outbound-only connections. If FinTether is described only as "keep working on your home machine from your phone", that user story is already covered for Claude subscribers without a gateway, domain or TLS certificate. Beyond that story, the two products do different jobs:

| Dimension | Claude Code Remote Control | FinTether |
| --- | --- | --- |
| Core job | A web or mobile window into a Claude Code session running on your machine | Lets an agent running elsewhere call a bounded set of tools on an enrolled machine over MCP |
| Where the agent runs | On the local machine; the phone or browser sends input and shows output | Anywhere: a cloud agent, another computer or a custom harness, while tools run on the device |
| Agent and model | Claude Code on a Pro, Max, Ultra, Team or Enterprise plan; API keys, Bedrock and other providers are not supported | Any agent that speaks MCP over HTTPS with OAuth (for example Cursor, Codex or a custom harness); model-independent |
| Relay and control plane | Traffic goes through the Anthropic API | A gateway the owner runs (Apache-2.0), with the owner's own TLS certificate and sign-in |
| Governance | Claude Code permission modes; Team and Enterprise admin settings; optional Trusted Devices | Per-agent, per-device OAuth grants listing exact tools; folder limits and device policy; browser approval for every write; hash-chained audit logs on gateway and device; optional FinShield OS-level confinement |

Claude projects can also hand a thread to your own computer through Remote Control, but the agent doing the work is still Claude Code running there. Positioning should lead with FinTether's job: any MCP agent, wherever it runs, reaching a private machine through a self-hosted gateway, with per-agent tool grants, approval for writes and a tamper-evident record. Mobile access is a consequence of that design, not the pitch. Source checked: the Remote Control documentation linked above, read on 2026-12-04; not installed or tested.

### 2.6 Public discussions do not establish a paying market

Some users keep assembling their own tools; others find SSH, official remote control or cloud sessions sufficient. Open-source projects and launch posts show people working on a problem, not stable renewals. Validate task frequency, failure cost, the payer and acceptable operating burden separately. This report does not derive market size, customer proportions or revenue forecasts from post counts.

## 3 Requirements and priorities

P0 covers the earliest complete experience to validate. P1 supports sustained workflows. P2 covers segment-specific extensions. Priorities reflect evidence and project fit, rather than exhaustive frequency rankings or committed roadmap decisions.

| ID | Priority | User need | Audience |
| --- | --- | --- | --- |
| R01 | P0 | Connect and complete a first real task | Individuals and developers |
| R02 | P0 | Reliable unattended access and understandable recovery | Users away from the desk and operators |
| R03 | P0 | Enforced, bounded authorization | All users granting access |
| R04 | P0 | Use live data and make execution location clear | File and business users |
| R05 | P1-high | Deliver important requests to phones and apply approvals | Users away from the desk |
| R06 | P1-high | Task-scoped authorization with fewer interruptions | Individuals and small teams |
| R07 | P1 | Reuse existing local tools and MCP servers | Developers and integrators |
| R08 | P1 | Upload inputs, download artifacts and preview results | Developers and business users |
| R09 | P1 | Observe, cancel and safely retry long tasks | Build, operations and automation users |
| R10 | P1 | Consistent access across clients and devices | Heavy users of multiple models |
| R11 | P1-pilot | Share live files between two people or a small team | Small business teams |
| R12 | P2 | Use different capabilities on different machines | Advanced developers and build teams |
| R13 | P2 | Always-on deployment and explicit offline behavior | Users away from the desk and long-task users |
| R14 | P2 | Enterprise governance and attributable audit records | Enterprise IT and platform teams |
| R15 | P2 | Reviewable and recoverable changes | File users and developers |
| R16 | P2 | Voice and one-handed interaction | Heavy mobile users |

### R01 Connect and complete a first real task

After selecting a directory, pairing and adding a client, successfully read a file or run an approved tool. Automatically check TLS, connectivity, authentication and client capabilities.

Evidence assessment: Strong: multiple independent help requests; conversion is unverified. Sources: [Can someone explain Open AI’s secure MCP tunnel? Trying to give two chats access to shared drive.](https://www.reddit.com/comments/1xgjwub/); [Local MCP server over Streamable HTTP, driven by an agent on a different machine without exposing anything](https://www.reddit.com/comments/1vue6ty/); [What happened to /remote-control?](https://www.reddit.com/comments/1ubdt4w/).

Project comparison: Setup currently requires a self-hosted gateway, domain and certificate. Measure time to the first successful task, not installation success.

### R02 Reliable unattended access and understandable recovery

Show device, session, account and task state separately. Recover status and results after disconnection, provide actionable authentication diagnostics, and avoid blind retries when external effects are uncertain.

Evidence assessment: Strong: repeated help requests across months; not a failure-rate estimate. Sources: [Working remotely and then Claude stops with need to sign in](https://www.reddit.com/comments/1yanze5/); [Always-on Windows 11 home server for Claude Code: Remote Control sessions die overnight and won't reconnect](https://www.reddit.com/comments/1woqlw6/); [Is there a way to reconnect remote control when it dies?](https://www.reddit.com/comments/1y4leyf/); [Anyone else having a terrible experience with Claude Code's remote control?](https://news.ycombinator.com/item?id=47645915).

Project comparison: The execution guide requests cancellation on disconnect, marks interrupted work after restart and does not automatically rerun it. Preserve and explain this security contract instead of simply adding retries.

### R03 Enforced, bounded authorization

Bound access by directory, tool, operation and expiry. Keep raw credentials out of agent context. Remote access should be off by default, with visible, revocable permissions.

Evidence assessment: Strong: independent requests and discussion; willingness to pay is unproven. Sources: [How to handle permissions without going mad?](https://www.reddit.com/comments/1q3r66r/); [Show HN: Armour – A secure stdio MCP proxy, written in Go](https://news.ycombinator.com/item?id=46696348); [Tell HN: Check your Claude settings, it may have silently enabled remote access](https://news.ycombinator.com/item?id=49565799).

Project comparison: OAuth scopes, device policy, approvals and auditing already exist. Workspace execution is explicitly not an OS sandbox and that path is not wired to FinShield.

### R04 Use live data and make execution location clear

Read the latest original file and show the target device, directory and version. Explain which tool results reach the cloud model, who controls the relay and when charges apply.

Evidence assessment: Moderately strong: specific business requests and stale-copy problems. Sources: [Can someone explain Open AI’s secure MCP tunnel? Trying to give two chats access to shared drive.](https://www.reddit.com/comments/1xgjwub/); [How to automate local file transfer](https://www.reddit.com/comments/1vvoev8/); [Claude Desktop app locking MCP filesystem session to a single device? "Bridge not connected" error](https://www.reddit.com/comments/1x52qms/); [Anyone Having Issues With Running Claude Code From Phone?](https://www.reddit.com/comments/1w5ef62/).

Project comparison: Access to the original machine fits the current positioning. Files residing locally does not mean their contents never leave the device.

### R05 Deliver important requests to phones and apply approvals

Prioritize pending approvals and failures. Show the exact command, target and diff, bind approval to the actual parameters, reject stale approvals and allow ordinary progress to remain silent.

Evidence assessment: Strong: multiple usage reports; native and open-source alternatives already exist. Sources: [Show HN: Pulse – Dashboard for Claude Code, approve tool calls from your phone](https://news.ycombinator.com/item?id=48612844); [Show HN: Catnip – Run Claude Code from Your iPhone Using GitHub Codespaces](https://news.ycombinator.com/item?id=46544142); [Why Claude get stuck on authorization when using remote access](https://www.reddit.com/comments/1xykrd6/); [Remote control not working right](https://www.reddit.com/comments/1uax8oz/).

Project comparison: Browser approval has a foundation. Validate mobile delivery, state consistency and execution acknowledgements.

### R06 Task-scoped authorization with fewer interruptions

Allow repeated operations within selected directories, tools and an expiry. Ask again for boundary crossings or high-impact actions, and show the effective rules.

Evidence assessment: Strong: similar requests appear early in the year and later. Sources: [How to handle permissions without going mad?](https://www.reddit.com/comments/1q3r66r/); [Claude constantly asking for permissions with sandbox settings](https://www.reddit.com/comments/1so9uqk/); [tips on using sandbox effectively?](https://www.reddit.com/comments/1wgz5fm/); [Approval fatigue is a real thing. Here's how we stopped signing off on every agent's work](https://www.reddit.com/comments/1y3lq3r/).

Project comparison: Workspace task consent already exists. Focus on usability and boundary validation rather than adding duplicate backend scopes.

### R07 Reuse existing local tools and MCP servers

Wrap existing stdio MCP servers, CLIs and scripts. Share configuration and instances across clients while authorizing each client separately.

Evidence assessment: Moderately strong: usage discussion and concrete alternatives. Sources: [How are you running your MCP servers — local or hosted?](https://www.reddit.com/comments/1r59p8d/); [Show HN: MCP Gateway – Zero-Trust Access to MCP Tool Servers](https://news.ycombinator.com/item?id=47704652); [Local MCP server over Streamable HTTP, driven by an agent on a different machine without exposing anything](https://www.reddit.com/comments/1vue6ty/).

Project comparison: tools.toml and mcp_stdio already exist. Test common-server compatibility, lifecycle handling and permission isolation.

### R08 Upload inputs, download artifacts and preview results

Transfer screenshots and input files, download actual outputs and verify their versions. For development, inspect local pages or simulator results.

Evidence assessment: Moderately strong: concrete workflow feedback and dedicated tools. Sources: [Show HN: Context-drop – CLI tool to to share files/images between remote agents](https://news.ycombinator.com/item?id=48259280); [Show HN: Vibefs – A file preview server for remote vibe coding](https://news.ycombinator.com/item?id=46886909); [Anyone else having a terrible experience with Claude Code's remote control?](https://news.ycombinator.com/item?id=47645915); [Stop Doom Scrolling, Start Doom Coding: Build via the terminal from your phone](https://news.ycombinator.com/item?id=46517458).

Project comparison: Content upload and artifact download already exist. Workspace content, revisions and collected outputs have limits including 16 MiB. Returning only a remote path does not finish delivery.

### R09 Observe, cancel and safely retry long tasks

Provide stable task IDs, status, logs, cancellation and idempotency. Explain failures, disconnections and uncertain external effects, and establish whether hours-long jobs are required.

Evidence assessment: Moderately strong: developer accounts and reports of overnight task use. Sources: [Show HN: Amux – run Claude Code agents in parallel from your phone](https://news.ycombinator.com/item?id=47363707); [A remote control for your agents](https://news.ycombinator.com/item?id=47046119); [Anyone running Claude Code on a remote VM instead of locally?](https://www.reddit.com/comments/1xvc7u6/).

Project comparison: Asynchronous execution, status, idempotency and cancellation already exist. Workspace execution has a maximum requested duration of 600 seconds and bounded concurrency and logs; this is not continuous overnight agent execution.

### R10 Consistent access across clients and devices

Publish a compatibility matrix, authorize clients independently and make device selection explicit. Show the same task state on desktop and mobile without implicit session forks.

Evidence assessment: Moderately strong, but supply is established and differentiation needs validation. Sources: [Sessions started from the phone (Remote Control) never show up in `claude agents` or `claude --resume`. Workarounds I found](https://www.reddit.com/comments/1xwks33/); [Ask HN: Codex conversations failing to converge across devices?](https://news.ycombinator.com/item?id=49632749); [Ask HN: How Do You Connect OpenAI Secure MCP Tunnel with Claude Desktop](https://news.ycombinator.com/item?id=48791510).

Project comparison: FinTether does not include a chat app. Validate whether existing agent interfaces can fully consume its tools before building another chat interface.

### R11 Share live files between two people or a small team

Let separate identities access one directory with independent grants and revocation. Identify the initiator and prevent overwrites. Start with a read-only pilot.

Evidence assessment: Moderate: one specific request, insufficient to estimate a market. Sources: [Can someone explain Open AI’s secure MCP tunnel? Trying to give two chats access to shared drive.](https://www.reddit.com/comments/1xgjwub/).

Project comparison: Standard documentation centers on one owner. Validate multi-member sharing with design partners instead of treating one case as enterprise market validation.

### R12 Use different capabilities on different machines

Discover devices and capabilities, select an execution node and collect results. Recipient-device rules take precedence, with bounded delegation chains.

Evidence assessment: Moderate: a clear scenario in an advanced-user sample. Sources: [Has anyone actually built a multi-machine agent network where one session delegates to others?](https://www.reddit.com/comments/1w8g8cy/); [Show HN: Loopsy, a way for terminals and AI agents on different machines to talk](https://news.ycombinator.com/item?id=47973093); [Show HN: Fleetlayer – Framework for running many AI agents on multiple machines](https://news.ycombinator.com/item?id=50675831).

Project comparison: Begin with explicit target devices and task ownership. Complete multi-machine orchestration is not an initial requirement.

### R13 Always-on deployment and explicit offline behavior

Explain behavior when a host sleeps. Support an always-on small computer or VPS. Define offline queuing, expiry, cancellation and reauthorization before execution.

Evidence assessment: Moderate: users need continued execution, but not always on their original machine. Sources: [Always-on Windows 11 home server for Claude Code: Remote Control sessions die overnight and won't reconnect](https://www.reddit.com/comments/1woqlw6/); [How can I run AI agents 24/7 in the cloud without keeping my laptop switched on?](https://www.reddit.com/comments/1y7nw3s/); [Show HN: Vibe Remote – Code from your bed or the park with Claude Code/Codex](https://news.ycombinator.com/item?id=47421575).

Project comparison: There is currently no offline queue. Prioritize always-on deployment guidance over complex cloud migration, and do not imply that a powered-off host can execute its local tools.

### R14 Enterprise governance and attributable audit records

Distinguish organization, user, agent, device and tool identities. Retain approved parameters and versions, support centralized revocation and accommodate organizational networks.

Evidence assessment: Moderate: enterprise discussion exists, but procurement and budgets are unverified. Sources: [Show HN: MCP Gateway – Unifying Access to MCP Servers Without N×M Integrations](https://news.ycombinator.com/item?id=46136222); [Zero-Touch OAuth for MCP](https://news.ycombinator.com/item?id=48592163); [Show HN: CoSig – WebAuthn co-signing for MCP tool calls](https://news.ycombinator.com/item?id=47232761).

Project comparison: Audit infrastructure already exists. Independently validate team identity, deployment and procurement requirements. This evidence alone does not justify making corporate proxy support P0.

### R15 Reviewable and recoverable changes

Save recoverable state before changes and show diffs. Clearly distinguish recovery coverage for direct file tools, shell operations and external side effects.

Evidence assessment: Moderate: concrete boundary feedback, but universal rollback is complex. Sources: [[Mac MCP] - Give normal ChatGPT chats local Mac tools, now with Cloudflare Tunnel mode and undoable file edits](https://www.reddit.com/comments/1wit0u6/); [Approval fatigue is a real thing. Here's how we stopped signing off on every agent's work](https://www.reddit.com/comments/1y3lq3r/).

Project comparison: Immutable revisions do not imply that arbitrary host writes can be undone. Begin with an explicitly supported operation set.

### R16 Voice and one-handed interaction

Start tasks and answer important questions by voice. Prioritize alerts to avoid frequent interruptions.

Evidence assessment: Moderately weak: products and feedback exist, but the experience largely depends on the client. Sources: [Launch HN: Omnara (YC S25) – Run Claude Code and Codex from anywhere](https://news.ycombinator.com/item?id=46991591); [Show HN: Loop – your coding agents, from your phone](https://news.ycombinator.com/item?id=50413968); [My Claude Code now calls my phone when it needs me. No Twilio, no phone number, free](https://www.reddit.com/comments/1xhvnjw/).

Project comparison: Validate integration with existing clients first. The need for a separate FinTether voice product is unproven.

## 4 Products and alternatives

The comparison below uses public descriptions. It is not an installation test, performance ranking or current price list.

| Product or approach | Public positioning and overlap | Implication for FinTether | Verification scope |
| --- | --- | --- | --- |
| [Claude Remote Control](https://code.claude.com/docs/en/remote-control) | Native remote control of local sessions, retaining local MCP servers, tools and configuration; outbound connections. | Overlaps on the "away from the desk" user story only, so mobile handoff and no inbound ports are insufficient differentiators on their own. It does not let a different agent or model call tools on the machine; see the [2.5 clarification](#25-basic-connectivity-and-mobile-remote-control-already-have-alternatives). | Official documentation checked (again on 2026-12-04). Historical reports do not establish current failure rates. |
| [HAPI](https://github.com/tiann/hapi) | Multiple agents through mobile, web and native clients, approvals, terminals and an end-to-end encrypted relay. | Open-source options already cover multiple agents, self-hosting and mobile approvals. | Repository and feature descriptions checked; not installed or tested. |
| [Happy](https://github.com/slopus/happy) | Multi-agent orchestration and remote access using existing subscriptions. | Earlier reliability feedback is an opportunity lead, not a current performance assessment. | Repository descriptions from both research rounds; not tested. |
| [Omnara](https://github.com/omnara-ai/omnara) | Durable cloud agents with multiple connected device daemons and self-hosting; the October HN post explicitly describes this architecture. | Direct overlap is substantial; it should not be treated merely as a mobile coding app. | Repository and February/October HN posts checked; not tested. |
| [ZeroIDE-MCP](https://github.com/Danywalery/ZeroIDE-MCP) | Remote AI access to Windows PCs, multiple machines, approvals, scopes, audit and bounded undo. | Direct overlap with controlled local-tool access. | Repository checked. Its README explicitly disclaims a hardened sandbox; not tested. |
| [mcp-proxy](https://github.com/sparfenyuk/mcp-proxy) | A bridge between Streamable HTTP and stdio transports. | Transport conversion is already available as a component, not an exclusive core benefit. | Repository checked; do not confuse it with the Glama project of the same name. |
| [agentgateway](https://github.com/agentgateway/agentgateway) | A general proxy/gateway for agents and MCP servers. | General enterprise gateways have established competition; device workflows require separate comparison. | Repository checked; enterprise capabilities not individually tested. |
| [Paseo](https://news.ycombinator.com/item?id=47529963) | The author describes a phone, desktop and terminal agent interface, device daemons and an optional relay. | Self-hosted multi-platform interfaces already exist. | HN author post checked only; no unverified GitHub address is supplied. |
| [SSH + Tailscale + tmux/Mosh](https://news.ycombinator.com/item?id=46517458) | A common user-assembled combination for remote access and persistent sessions. | Experienced developers may find it sufficient. Demonstrate incremental value in setup, previews or authorization. | Actual use appears in multiple discussions; this is not an unused hypothetical workaround. |

## 5 Relationship to the current project

The documentation baseline is local `main` at commit `13959de`. No product tests were run for this research. Existing capabilities and potential gaps are recorded separately to avoid proposing backend capabilities that already exist.

| Area | Documented foundation | What needs validation or clarification |
| --- | --- | --- |
| Connection | Gateway, device daemon, OAuth and pairing | Whether a user can complete a first real task and diagnose authentication failures |
| Tool reuse | `tools.toml` and `mcp_stdio` | Common-service compatibility, multi-client lifecycle and permission isolation |
| Task authorization | Workspace task consent | Whether users understand the scope and the effective boundary matches the interface |
| Execution | Asynchronous tasks, state, idempotency and cancellation | Behavior after disconnection or restart, and recovery when external effects are uncertain |
| Delivery | Content upload, immutable revisions and artifact downloads | Whether attachments, previews and final files work through actual clients |
| Audit and isolation | Audit records and an optional FinShield backend on some tool paths | Separate protection boundaries for file tools and workspace execution |

The [workspace execution guide](../workspace-execution.md) documents constraints relevant to these scenarios:

- Disconnection requests cancellation. Unfinished records become `interrupted` after restart and are not automatically rerun. This is an execution and authorization contract, not something to replace with unlimited retries.
- A workspace action can request at most 600 seconds, with bounded concurrency and logs. It does not establish support for hours-long continuous agent tasks.
- Content, revisions and collected artifacts have limits including 16 MiB. Validate delivery with real reports, screenshots and documents.
- Programs run with the daemon's OS account permissions. The guide explicitly disclaims an OS sandbox, and the Standard workspace execution path is not currently wired to FinShield. Protections on other file-tool paths cannot be assumed to apply here.

Other references: [developer guide](../developer-guide.md), [environment preparation](../environment-preparation.md), [device daemon](../fintetherd.md) and [editions](../editions.md).

## 6 Initial workflows to validate

### 6.1 One user accessing existing files and tools

From an existing remote AI client, the user selects an online device, reads a current file, runs a preconfigured tool, confirms an operation when needed and retrieves the actual artifact. Start with tasks that really depend on the original environment, such as uncommitted code, existing business scripts or local reports.

Validate setup, execution location, bounded authorization, disconnection recovery and artifact delivery together. Successful installation or returning a remote file path alone is insufficient.

### 6.2 Two people sharing read-only access to a live business directory

Two users access the same directory under separate identities, grant and revoke access independently, verify that the files are current and identify who initiated operations. Begin with read-only access to discover actual account, organization and sharing requirements before adding collaborative editing.

This scenario comes from a concrete request but has a small evidence base. Use it as a design-partner pilot rather than immediately building a complete enterprise platform.

### 6.3 Work to defer

- A complete mobile IDE or a new chat and voice product.
- Complex multi-machine agent orchestration, automatic cloud migration and a complete scheduling platform.
- Universal rollback promises for arbitrary shell side effects.
- Broad enterprise governance without procurement interviews.

## 7 Validation and unfinished research

### 7.1 Pilot metrics

These are proposed measurements, not observed results.

| Metric | Question it addresses |
| --- | --- |
| Time to first successful task, failed steps and requests for help | Does setup actually become easier? |
| Task completion over 24 hours away from the desk, stall reasons and status accuracy | Is reliability adequate for real use? |
| Detection and recovery time after authentication expiry | Can users recover without returning to the original machine? |
| Repeated approvals, incorrect allows and incorrect denials per task | Does scoped authorization balance progress and boundaries? |
| Correct-version artifacts successfully retrieved | Is final delivery complete? |
| Existing alternatives, willingness to operate infrastructure and purchasing budget | Is there incremental value and an identifiable payer? |

Narrow or revise the entry point if most tasks do not need the original machine or users find SSH, official remote control and existing cloud environments sufficient.

### 7.2 Research still to complete

- Verify each rule-based candidate for relevance, separating launches, usage, duplicate incidents and irrelevant matches.
- Read remaining submissions, external links and relevant comments, updating individual reading status.
- Supplement Reddit enumeration when lawful, usable data access is available. Verify publication dates rather than substituting comment dates.
- Install and use alternatives through real clients to compare actual capabilities, beyond public descriptions.
- Interview actual users about task frequency, failure costs and willingness to pay.

The priorities are traceable interim judgments. When new evidence changes them, retain the sources and reasons for revision, and link requirements selected for implementation to a concrete design or issue.
