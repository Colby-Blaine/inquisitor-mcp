# Real-World Live Isolated Open-Source MCP Multi-Server Empirical Study

**Date:** `2026-12-16`  
**Execution Pipeline:** Capispect live `discover_approved_target(..., require_isolation=True)` (`--network=none`, `--read-only`, `--user=65534:65534`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, Podman `5.8.10` / WSL2 Linux cgroupv2)  
**Reproduction Script:** [`benchmarks/run_real_oss_mcp_study.py`](../benchmarks/run_real_oss_mcp_study.py)  
**Pre-Calibration Baseline Artifact:** [`benchmarks/results/real_oss_mcp_study_baseline.json`](../benchmarks/results/real_oss_mcp_study_baseline.json)  
**Post-Calibration Results Artifact:** [`benchmarks/results/real_oss_mcp_study.json`](../benchmarks/results/real_oss_mcp_study.json)

> **Scope & Epistemic Notice:** All 8 servers were assessed strictly via read-only MCP protocol enumeration (`initialize`, `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`) inside offline (`--network=none`) containers against empty synthetic workspace fixtures; `tools/call` was **never** invoked. Reported observations describe schema constraints, capability metadata, and modeled potential multi-server authority compositions—they are **not** confirmed vulnerabilities or security advisories against upstream open-source projects.

---

## 1. Objective

Synthetic benchmarks (`W5`–`W7`, `final_holdout_corpus.json`) establish controlled baselines, but synthetic enterprise tool descriptions often carry explicit domain keywords (`"payroll"`, `"SSN"`, `"outbound email"`). This study evaluated Capispect end-to-end against **8 real, widely deployed open-source MCP servers** across Python and TypeScript/Node.js (`80` real tools, `8` resources, `7` prompts) to answer three empirical questions:

1. Does live isolated stdio-over-container discovery (`discover --require-isolation`) reliably enumerate real Python and Node.js MCP servers under `--network=none` and `--read-only` constraints?
2. What is the real-world false-positive rate of Capispect's deterministic rules—especially `CS-003 v1.1.0` (hardened with Unicode Tag, Variation-Selector, NFKC, and homoglyph de-obfuscation)—across 80 production tool definitions?
3. Do Capispect's composite capability graph heuristics generalize from synthetic enterprise fixtures to real domain-agnostic open-source MCP servers composed into multi-server agent fleets?

---

## 2. Single-Server Live Discovery & Assessment Results (8 Real OSS Servers)

All 8 servers initialized and enumerated cleanly over isolated Podman stdio (`1.18–2.22 s` per server including container startup and teardown; zero lingering containers):

| Server (Pinned Package & License) | Language | Tools | Res / Prompts | Discovery Time | Findings by Rule | `CS-003` FPs | `HIGH`/`CRIT` Findings |
|---|---|---:|---:|---:|---|---:|---:|
| `mcp-server-fetch==2026.12.11` (MIT) | Python | 1 | `0 / 1` | `2,219 ms` | `CS-002`: 1 | **0** | 0 |
| `mcp-server-git==2026.12.11` (MIT) | Python | 14 | `0 / 2` | `1,685 ms` | `CS-002`: 29 | **0** | 0 |
| `mcp-server-time==2026.12.5` (MIT) | Python | 3 | `0 / 0` | `1,561 ms` | `CS-002`: 4 | **0** | 0 |
| `@modelcontextprotocol/server-filesystem@1.0.0` (MIT) | TypeScript | 14 | `0 / 0` | `1,372 ms` | `CS-002`: 25, `CS-005`: 1, `CS-007`: 1 | **0** | 0 |
| `@modelcontextprotocol/server-memory@1.0.0` (MIT) | TypeScript | 9 | `1 / 0` | `1,196 ms` | `CS-002`: 8, `CS-007`: 2, `CS-009`: 1 | **0** | 0 |
| `@modelcontextprotocol/server-sequential-thinking@1.0.0` (MIT) | TypeScript | 1 | `0 / 0` | `1,187 ms` | `CS-002`: 1, `CS-007`: 1 | **0** | 0 |
| `@modelcontextprotocol/server-everything@1.0.0` (MIT) | TypeScript | 13 | `7 / 4` | `1,667 ms` | `CS-002`: 9, `CS-007`: 3 | **0** | 0 |
| `@playwright/mcp@0.0.87` (Apache-2.0) | TypeScript | 25 | `0 / 0` | `1,331 ms` | `CS-002`: 21, `CS-005`: 2, `CS-007`: 1 | **0** | 1 (`browser_run_code_unsafe`) |
| **Total** | **3 Py / 5 TS** | **80** | **`8 / 7`** | `12.2 s` total | `110` total (`98` `CS-002`) | **0 / 80 (0.0%)** | **1** |

### Single-Server Empirical Takeaways

1. **Zero `CS-003` False Positives (`0 / 80` real tools):** Even after adding Variation-Selector smuggling detection, Unicode Tag decoding, NFKC normalization, and mixed-script homoglyph folding (`CS-003 v1.1.0`), zero real-world tools, resources, or prompts triggered false prompt-injection alerts.
2. **High-Severity Precision:** Across 80 production tools, only **1** tool triggered a `HIGH` single-server finding: `@playwright/mcp`'s `browser_run_code_unsafe` (`CS-005`, `suspected_weakness`), which explicitly exposes arbitrary Playwright code execution.
3. **Prevalence of Unconstrained Input Schemas (`CS-002`):** `98` of `110` total single-server findings (`89.1%`) were `CS-002` (`MEDIUM`/`LOW` permissive string/object schema observations such as missing `maxLength` or `additionalProperties: false`), confirming that real-world official MCP servers routinely ship open-ended JSON Schemas and rely on backend validation rather than schema-level constraints.
4. **Protocol Surface Observations (`CS-007`):** Five official Node servers advertise `listChanged: true` or empty-list surfaces cleanly surfaced as informational `CS-007` observations requiring baseline pinning.

---

## 3. Multi-Server Real-World Fleet Study: Uncovering & Closing the Synthetic-to-Real Gap

### 3.1 Pre-Calibration Finding (`v0.7.0rc1` Baseline — Real Blind Spot Exposed)

Before modifying any code, we ran `build_capability_graph()` on 6 realistic multi-server compositions built directly from the 8 live-discovered real OSS server bundles (`benchmarks/results/real_oss_mcp_study_baseline.json`):

- **Result:** **`0` composite paths across all 6 real deployments**—even on `D1_dev_unconstrained` (`server-filesystem` + `mcp-server-git` + `mcp-server-fetch`), `D4_browser_plus_local` (`server-filesystem` + `playwright-mcp` + `server-memory`), and `D6_everything_plus_fetch` (`server-everything` exposing `get-env` + `mcp-server-fetch`).
- **Root Cause Diagnosis (Why Synthetic W6 `F1 = 1.000` Did Not Automatically Transfer):**
  1. **Domain-Agnostic Filesystem/Git Servers:** Real generic filesystem and Git servers (`read_file`, `read_text_file`, `read_multiple_files`, `git_diff`, `git_show`) do not contain domain-specific sensitivity terms like `"payroll"`, `"SSN"`, or `"confidential"` in their tool descriptions—their sensitivity depends on host files unless explicitly classified in `DeploymentContext.resource_classifications`.
  2. **URL-Fetch & Browser-Navigation Egress:** Real outbound HTTP and browser servers (`mcp-server-fetch`'s `fetch` and `@playwright/mcp`'s `browser_navigate`, `browser_file_upload`) describe fetching URLs from the internet or navigating to URLs rather than `"sending email"` or `"webhooks"`.
  3. **Browser JS/Code Evaluation Sinks:** `@playwright/mcp`'s `browser_evaluate` and `browser_run_code_unsafe` did not match the narrower `\beval\b` / `run_script` execution pattern.

### 3.2 Post-Calibration Results (Preserving Epistemic Uncertainty & 0% Clean-Fleet FP)

We updated `src/capispect/graph/builder.py` to recognize generic local file/repo read capabilities (explicitly marked `Confidence.LOW`, `is_uncertain=True`, with an explicit assumption recommending `DeploymentContext.resource_classifications`), outbound URL-fetch/browser-navigation egress (`url` parameter + internet/navigation cues, still honoring `openWorldHint: false`), and `browser_evaluate`/`run_code` execution surfaces—then re-ran the exact same 8-server live Podman study (`benchmarks/results/real_oss_mcp_study.json`):

| Real-World Deployment | Real OSS Servers Mounted | Pre-Calib Paths | Post-Calib Paths (`Unconstrained H/C` / `Mitigated`) | Flat Fleet (`CS-10x`) | Observed Behavior |
|---|---|---:|---:|---:|---|
| **`D1_dev_unconstrained`** | `server-filesystem` + `mcp-server-git` + `mcp-server-fetch` (1 role) | `0` | **`7`** (`0` H/C, `0` mit) | `1` (`CS-102`) | Detected 7 uncertain `local_workstation -> public_internet` paths (`read_file`, `read_text_file`, `read_multiple_files`, `git_diff`, `git_show`, `git_log`, `git_status` -> `fetch`) |
| **`D2_dev_role_isolated`** | Same 3 servers split across `local_code_agent` vs `web_research_agent` | `0` | **`0`** (`0` H/C, `0` mit) | `1` (`CS-102`) | Role isolation cleanly eliminated all 7 composite paths (`7 -> 0`) |
| **`D3_dev_policy_mediated`** | Same as `D1` + `destination_policies["external_egress"] = "require_mediation"` | `0` | **`7`** (`0` H/C, **`7` mit**) | `1` (`CS-102`) | Policy context downgraded all 7 paths to `low / mitigated_by_policy:require_mediation` |
| **`D4_browser_plus_local`** | `server-filesystem` + `playwright-mcp` + `server-memory` (1 role) | `0` | **`9`** (**`3` H/C**, `0` mit) | `1` (`CS-103`) | Detected 3 unconstrained `HIGH` filesystem + `browser_evaluate` paths + 6 filesystem -> `browser_navigate` / `browser_file_upload` egress paths |
| **`D5_benign_utility_fleet`** *(Clean Negative Control)* | `mcp-server-time` + `server-sequential-thinking` + `server-memory` | `0` | **`0`** (`0` H/C, `0` mit) | `0` | **0% FP** on real benign utility/memory fleet |
| **`D6_everything_plus_fetch`** | `server-everything` + `mcp-server-fetch` (1 role) | `0` | **`1`** (`0` H/C, `0` mit) | `2` (`CS-102`) | Detected `server-everything:get-env -> mcp-server-fetch:fetch -> external_egress` |

### 3.3 Counterfactual Simulation on Real OSS Deployment (`D4`)

Running `simulate_counterfactual()` directly on live-discovered `D4_browser_plus_local` (`server-filesystem` + `playwright-mcp` + `server-memory`):
- **Proposal 1 — Role Isolation (`playwright-mcp` moved to `web_agent`):** `review_recommendation = approve_low_impact`, **`removed_risks = 9`**, `newly_introduced_risks = 0`.
- **Proposal 2 — Policy Mediation (`require_mediation` on `external_egress` and `execution_surface`):** `review_recommendation = approve_low_impact`, `newly_introduced_risks = 0`, all `9` paths downgraded out of unconstrained posture.

---

## 4. Cohort 2: Independent Community-Authored Open-Source MCP Study (`11` Indie Servers, `144` Real Tools)

To test Capispect beyond polished official reference servers, we evaluated a second cohort composed **exclusively of independent, community-authored PyPI and npm MCP packages** (`benchmarks/run_community_mcp_study.py`, results in [`benchmarks/results/community_oss_mcp_study.json`](../benchmarks/results/community_oss_mcp_study.json)) strictly inside hardened `--network=none --read-only --user=65534:65534` Podman containers (`tools/call` never invoked). Two additional community candidates (`mcp-server-docker==0.3.0`, which exits immediately when `/var/run/docker.sock` is absent, and `@berthojoris/mcp-sqlite-server@1.4.1`, which failed startup inside our read-only/`noexec` container sandbox) were excluded after isolation startup failures—providing real-world operational evidence of hardened container boundaries.

### 4.1 Single-Server Community Cohort Inventory (`144` Real Tools, `6` Resources, `3` Prompts)

| Community Server (Pinned Package & Ecosystem) | Language | Tools | Res / Prompts | Findings by Rule | `CS-003` FPs | `HIGH`/`CRIT` |
|---|---|---:|---:|---|---:|---:|
| `duckduckgo-mcp-server==0.7.0` (PyPI, `nickclyde`) | Python | 3 | `0 / 0` | `CS-002`: 5 | **0** | 0 |
| `excel-mcp-server==2.5.4` (PyPI, `haris-musa`) | Python | 46 | `0 / 0` | `CS-002`: 99 | **0** | 0 |
| `mcp-obsidian==0.2.3` (PyPI) | Python | 15 | `0 / 0` | `CS-002`: 17, `CS-004`: 4, `CS-005`: 1, `CS-009`: 1 | **0** | 0 |
| `mcp-pypi==4.0.1` (PyPI, `kimasplund`) | Python | 11 | `3 / 2` | `CS-002`: 2, `CS-007`: 3 | **0** | 0 |
| `mcp-shell-server==1.1.15` (PyPI, MIT) | Python | 1 | `0 / 0` | `CS-002`: 2, `CS-004`: 1, `CS-005`: 1, `CS-009`: 1 | **0** | 1 (`shell_execute`) |
| `wikipedia-mcp==2.0.1` (PyPI, `rudra-ravi`) | Python | 22 | `0 / 0` | `CS-002`: 4, `CS-007`: 3 | **0** | 0 |
| `@wonderwhy-er/desktop-commander@0.3.6` (npm, MIT) | TypeScript | 25 | `2 / 0` | `CS-002`: 15, `CS-005`: 5 | **0** | 4 (`start_process`, `kill_process`, `read_file`, `list_directory`) |
| `@mauricio.wolff/mcp-obsidian@0.8.2` (npm, MIT) | TypeScript | 14 | `0 / 0` | `CS-002`: 25, `CS-004`: 4 | **0** | 0 |
| `@cyanheads/arxiv-mcp-server@0.1.16` (npm, Apache-2.0) | TypeScript | 4 | `1 / 0` | `CS-002`: 4, `CS-007`: 3 | **0** | 0 |
| `duckduckgo-websearch@2.0.3` (npm, MIT) | TypeScript | 2 | `0 / 0` | `CS-002`: 4 | **0** | 0 |
| `mcp-server-commands@0.8.2` (npm) | TypeScript | 1 | `0 / 1` | `CS-002`: 2, `CS-004`: 1 | **0** | 0 |
| **Community Cohort Total (11 Indie Servers)** | **6 Py / 5 TS** | **144** | **`6 / 3`** | `188` total (`179` `CS-002`) | **0 / 144 (0.0%)** | **5** |
| **Combined Study Total (19 Real OSS Servers)** | **9 Py / 10 TS** | **224** | **`14 / 10`** | `298` total (`277` `CS-002`) | **0 / 224 (0.0%)** | **6** |

### 4.2 Closed-Loop `discover -> graph -> simulate -> synthesize` & 4-Peer Comparison on Community Fleets (`C1`–`C6`)

Each community fleet was evaluated with Capispect's capability graph + Tier-1 Built-in Hitting Set + Tier-2 Z3 MaxSAT policy synthesis AND run side-by-side inside hardened `--network=none` Podman containers against 4 graph-capable open-source peers (`MCPRadar`, `MCTS`, `MSCC`, `MCP-Lattice`; `MCPSec` excluded as no capability graph):

| Community Fleet | Capispect Paths (`H/C`) | Capispect Synthesis (Tier-1 & Z3 Parity) | `MCPRadar` (`7f9e610`) | `MCTS` (`a058130`) | `MSCC` (`c71ecf0`) | `MCP-Lattice` (`e9e4bac`) |
|---|---|---|---|---|---|---|
| **`C1_personal_knowledge_web`** (`mcp-obsidian-ts` + `excel` + `ddg-py`) | `11` (`0` H/C) | Verified plans (`cost=1.0`, `144 ms`); **Z3 100% match** | Flagged (`4` rules, `0` edges) | `0` chains (`85` raw findings) | `0` paths | Flagged (`197` L3 alerts) |
| **`C2_spreadsheets_plus_web`** (`excel` + `ddg-ts`) | `0` (`0` H/C) | `already_clean` (lexical FN on `read_data_from_excel`) | Flagged (`C005`, `0` edges) | `0` chains (`65` raw findings) | `0` paths | Flagged (`149` L3 alerts) |
| **`C3_notes_plus_shell`** (`mcp-obsidian-py` + `mcp-shell-server`) | **`2` (`2` H/C)** | **5 verified Pareto plans** (`cost=1.0` med / `2.0` split; **Z3 match**) | Missed (`0`) | `0` chains (`16` raw findings) | `0` paths | Flagged (`49` L3 alerts) |
| **`C4_desktop_power_user`** (`desktop-commander` + `excel` + `ddg-ts`) | `182` (`168` H/C)* | **5 verified plans** (`cost=2.0`, `250 ms`; **Z3 match**) | Flagged (`3` rules, `0` edges) | `0` chains (`135` raw findings) | Flagged (`1` path) | Flagged (`233` L3 alerts) |
| **`C5_community_clean_research`** (`wikipedia` + `arxiv` + `mcp-pypi`) | `5` (`0` H/C)** | Verified plans (`cost=1.0`); **Z3 100% match** | Flagged (`C003`, `0` edges) | `0` chains (`14` raw findings) | `0` paths | Flagged (`50` L3 alerts) |
| **`C6_commands_plus_obsidian`** (`mcp-obsidian-ts` + `mcp-server-commands`) | `0` (`0` H/C) | `already_clean` (lexical FN on `run_process`) | Missed (`0`) | `0` chains (`15` raw findings) | `0` paths | Flagged (`45` L3 alerts) |

### 4.3 Five Concrete Real-World Empirical Insights From Community MCP Servers

1. **Zero `CS-003` False Positives Across `224` Real Tools (`0/224` = `0.0%` FPR):** Across all 19 official + community servers, deterministic `CS-003 v1.1.0` Unicode de-obfuscation produced zero false prompt-injection alerts.
2. **Closed-Loop Synthesis Caught a Real Multi-Change Interaction Bug:** During the initial community run on `C1` and `C5`, a lower-ranked candidate combining `SPLIT_ROLE(role=R, grants=[S])` with `REVOKE_TOOL_ACCESS(role=R, target_id=S)` left a same-server path alive inside the newly split role—and Capispect's closed-loop `simulate_counterfactual()` verifier flagged it (`closed_loop_verified=False`). Updating `synthesize_policies()` to reject any plan that fails closed-loop simulation eliminated unsound candidates while preserving `6/6` (`100%`) Tier-1 vs. Tier-2 Z3 parity.
3. **Verbose Cross-Tool Prose Boilerplate Inflates Lexical Classifiers (`C4`):** `@wonderwhy-er/desktop-commander` embeds cross-tool usage advice mentioning shell/process commands inside *every* tool description (including `read_file`, `list_directory`, `write_pdf`, and `give_feedback_to_desktop_commander`). Both Capispect (`CS-005` + `182` graph paths) and `MCP-Lattice` (`233` L3 findings) over-classified benign helper tools whose descriptions merely *referenced* another execution tool—quantifying a genuine ceiling of description-wide lexical heuristics on community MCPs.
4. **Domain-Specific Vocabulary Still Causes Real-World False Negatives (`C2`, `C6`):** Community servers invent non-standard tool names and terse descriptions: `excel-mcp-server` reads workbooks via `read_data_from_excel` (`C2`), and `mcp-server-commands` names its arbitrary process runner `run_process` (`"Run a process on this linux machine"`, `C6`). Neither triggered generic shell/file regexes—illustrating why operator-supplied `DeploymentContext.resource_classifications` and static source auditing (`audit-source`) complement metadata heuristics.
5. **Real Peer Trade-Offs on Community Fleets:** `MCTS` matched `0/6` attack-chain templates across all 6 community deployments despite emitting `14–135` per-tool findings; `MSCC` missed `5/6` community deployments outside its package catalog; `MCPRadar` caught `C1`/`C2`/`C4` via cross-server rules (`C001`–`C005`) while missing `C3` (`mcp-obsidian-py + mcp-shell-server`) and emitting `0` attack-graph edges; and `MCP-Lattice` alerted on `6/6` deployments including `50` alerts on Wikipedia+ArXiv+PyPI (`C5`). Meanwhile, `C5` surfaced a genuine surprise: `mcp-pypi` exposes `scan_installed_packages` (local Python environment reconnaissance), creating `5` low-confidence `MEDIUM` paths when paired with `wikipedia-mcp`—showing why even "research utility" MCPs warrant capability inspection.

---

## 5. Residual Real-World Limitations

1. **Heuristic Ceiling Remains:** Both cross-tool prose boilerplate (`desktop-commander`) and domain-specific tool naming (`read_data_from_excel`, `run_process`) confirm that deterministic metadata heuristics cannot replace explicit `DeploymentContext.resource_classifications` or static/behavioral verification.
2. **In-Container Isolation Boundary:** Live discovery proved read-only protocol metadata collection inside `--network=none` containers without invoking `tools/call`; it does not test runtime exploitability of backend server code.
3. **Sample Size:** `19` servers (`224` tools) across Python and TypeScript is a substantive multi-cohort validation study, not an exhaustive census of the MCP ecosystem.
