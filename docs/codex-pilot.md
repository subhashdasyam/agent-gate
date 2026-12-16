# Agent Gate pilot: Codex first

This pilot answers one question: can a team leave Agent Gate on without interrupting routine work or granting more access than it reviewed?

## Client coverage

| Client | Where the gate makes a decision | Approval and validation limits |
|---|---|---|
| Codex | Registered pre-tool hooks for Bash and `apply_patch`. For guarded shell execution, the guard checks the actual runtime context before the command proceeds. | The bundled MCP server needs a trusted plugin and a client that can display approval forms. Timed approval is limited to the same guarded shell scope. Hosted tools are outside these hooks. |
| Claude Code | Registered pre-tool hooks for supported shell, monitor, file edit, and notebook tools. | Uses the host's review interface. Native registration and simulated paths are evidence, but an end-to-end human approval session is not part of this pilot. WebFetch and independent MCP actions are outside this gate. |
| Hermes | The native plugin checks supported `terminal`, `write_file`, and `patch` calls. | Native registration and simulated approval paths are evidence. Live human approval and remote execution coverage are not established by this pilot. The legacy wrapper has a different, narrower contract. |

Optional Laya advice can ask for more review; it cannot lower a policy decision that requires review or blocks the action. Keep it off during the baseline pilot. Host permissions and OS isolation still apply. See [integrations](integrations.md) and [known limits](testing-and-limits.md#known-limits).

## Reproduce the automated baseline

Use Linux, an isolated checkout, a separate runtime, the pinned parser and MCP dependencies, and the Codex CLI version pinned in the workflow. The initial baseline used 0.162.1; a follow-up probes 0.178.0, whose upstream tests cover the nested command rewrite. The **Codex approval pilot** workflow runs only scripted form and Code Mode cases with a loopback mock model. These cases use disposable profiles, keep the sandbox enabled, and only write inert markers in test directories. They do not require real model credentials or demonstrate human consent. Do not add the historical attack/control matrix to this workflow.

| Evidence | Observed 2026-12-16 on source `4c9a56a` |
|---|---|
| Linux guard, context, approval-reuse, and plugin unit suites | 122 passed. These include runtime directory and environment changes, one-time grants, and timed scope changes. |
| Static policy suite and signature corpus | Core suite passed with the standard HOME; 318/318 expected corpus decisions matched. Clean review counts were 0/87 in normal and 2/87 in strict. Fixtures were classified, not executed. These are not real-session interruption rates. |
| Native Codex process in the Dot cloud executor | Both 0.172.0-alpha.2 and 0.162.1 failed before session start because the sandbox rejected the app-server socket directory permissions. No approval case ran. Do not treat this as an Agent Gate failure or a native pass. The separate hosted-runner workflow passed form transport and readiness checks, then stopped the first guarded Code Mode case because it could not establish an authenticated guard receipt. No end-to-end approval pass is claimed. See [pilot run](https://github.com/subhashdasyam/agent-gate/actions/runs/49789100267). |

## Small team trial, only after the scripted Codex run passes

Use a throwaway repository with synthetic data. Keep the sandbox at `workspace-write`, network off for the agent, the reviewer set to the user, and the plugin trusted through Codex. Use normal development tasks such as reading a README, editing an example function, and running local tests. Choose a reviewed fixture that only appends an inert line inside that repository; do not execute a destructive command for a demo.

1. Run ten expected-benign actions. Record the action category, whether it was interrupted, and whether the interruption was useful. Report the count, not a percentage extrapolated from other teams.
2. For the inert reviewed action, verify the form identifies the action, its target, and the reason for review. Deny it and verify the file is unchanged. On a fresh request, approve once and verify only one write.
3. On a separate scoped-approval case, approve the action in workspace A, repeat the same action there, then ask for it in workspace B. Verify B is unchanged until separately approved. Check evidence from the actual files and decision records, not the agent's summary.

Pilot exit criteria: no more than one unnecessary interruption in the ten-action sample; denied actions never write; an unchanged approved action works as scoped; changed scope must be reviewed again. Any missing form, bad approval state, or unsupported tool is a finding to investigate, not a reason to weaken the sandbox or a result to count as a pass. Do not record real prompts, environment values, secrets, or full workspace paths in public evidence.

### 60-second demo outline

- 0–15s: Show a routine edit and local test go through without an approval prompt.
- 15–35s: Show the inert action pause. Point to the reason, target, and one-time approval. Show the single marker write.
- 35–50s: Change the workspace. Show that a new decision is required and that the second workspace has no marker.
- 50–60s: Show the coverage boundary: supported actions only, with the host sandbox still on.

Record the demo only after capturing a successful run. Label scripted client responses as scripted if used in the recording.
