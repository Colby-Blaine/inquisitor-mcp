# Beyond Synthetic Benchmarks: Live Isolated Security Assessment, Composite Capability Graphs, and Closed-Loop Policy Synthesis Across 19 Real-World MCP Servers

*An empirical systems-security write-up based on reproducible measurements in Capispect (`v0.7.0rc1`–`CAPISPECT-003`).*

---

## Abstract

Model Context Protocol (MCP) security tools increasingly claim to detect "toxic tool combinations," "attack paths," and "capability drift." Yet most public evaluations rely on small synthetic fixtures or single-server prompt-injection tests—masking how deterministic scanners actually behave when confronted with real-world, community-authored MCP servers composed into multi-server agent deployments.

Using **Capispect**—an open-source, deterministic, zero-LLM MCP security assessment and continuous assurance framework—we report three reproducible empirical studies conducted strictly inside hardened `--network=none` Linux containers (Podman `5.8.10` / WSL2 cgroupv2):

1. **Controlled Comparative Calibration (`W5`–`W7`, 36 Frozen Cases):** Executing five pinned open-source peers (`MCPRadar`, `MCPSec`, `MSCC`, `MCTS`, `MCP-Lattice`) alongside Capispect inside isolated containers while separating unsupported surfaces (`N/A`) from false negatives.
2. **Real-World Multi-Cohort Discovery (`19` Live OSS MCP Servers, `224` Real Tools):** Live read-only stdio-over-container discovery across 8 official reference servers (`80` tools) and 11 independent community-authored PyPI/npm servers (`144` tools), evaluating both single-server rules (`CS-001`–`CS-010`, including `CS-003 v1.1.0` Unicode smuggling de-obfuscation) and 12 multi-server fleet compositions.
3. **Closed-Loop Advisory Policy Synthesis (`CAPISPECT-003`):** Evaluating a two-tier exact solver (built-in bounded Weighted Hitting Set + optional Z3 MaxSAT with native UNSAT cores) closed-loop verified through counterfactual simulation (`capispect simulate`).

Our real-world experiments expose concrete failure modes that synthetic benchmarks hid: a 0%-recall synthetic-to-real lexical blind spot on domain-agnostic reference servers, boilerplate cross-tool prose inflation on popular community power tools (`@wonderwhy-er/desktop-commander`), non-standard execution verb evasion (`mcp-server-commands`'s `run_process`), and a subtle multi-change synthesis interaction caught in the wild by closed-loop verification.

---

## 1. The Deployment Gap in MCP Security Assessment

Most MCP security tooling inspects servers **one at a time**, asking whether an individual tool description contains prompt injection or whether a client config file embeds a plaintext API key. In production agent deployments, however, security failures frequently emerge at the **deployment layer**:

- A benign local note-vault or filesystem server and a benign web-fetch or browser server are individually reasonable, yet mounting both into the same agent role creates a cross-trust-domain exfiltration path.
- Server metadata drifts silently across versions unless pinned to an externally anchored baseline that resists pull-request self-approval and rollback.
- Even when an analyzer flags 10+ composite paths, engineers still face an operational question: *what minimal change eliminates the prohibited paths without breaking legitimate agent workflows?*

Capispect addresses this gap through a deterministic, offline-first pipeline:

```text
discover --require-isolation  -->  graph build  -->  simulate  -->  synthesize
  (hardened --network=none         (role, trust,      (isolated      (exact Pareto
   Podman stdio collection)         policy graph)      pre-merge      plans + Z3
                                                       what-if)       UNSAT core)
```

---

## 2. Hardening the Scanner Itself: What Live Container Testing Caught

A security scanner that enumerates untrusted third-party MCP servers is itself a security-sensitive application. Capispect's `isolated_runner.py` and `discover --require-isolation` enforce `--network=none`, `--read-only`, bounded `noexec,nosuid` `/tmp` tmpfs, `--user=65534:65534`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, zero `-e` host environment passthrough, and kernel cgroupv2 memory/CPU/PID caps.

Unit tests verified the generated container arguments—but **live execution on Podman `5.8.10` / WSL2 Linux cgroupv2 uncovered three real issues unit tests could not see**:

1. **SIGTERM Teardown Race:** Calling `podman rm -f <name>` with a 10-second timeout raced against Podman's default 10-second `SIGTERM` grace period, leaving a timed-out container and its `sleep 300` descendant lingering after the timeout exception fired. Switching to immediate `kill` (`SIGKILL`) before `rm -f` eliminated the race (`< 3s` teardown, zero lingering containers).
2. **`anyio` `ExceptionGroup` Timeout Masking:** `mcp.client.stdio`'s `TaskGroup` wrapped `TimeoutError` inside nested `ExceptionGroup`s, bypassing `except TimeoutError`. Recursive unwrapping plus pre-exit `force_remove_container()` resolved it cleanly.
3. **Fail-Closed Cgroupv2 Delegation:** Default rootless WSL2 Podman shipped with empty `/sys/fs/cgroup/cgroup.subtree_control`, causing `crun` to refuse container startup rather than silently dropping `--memory`/`--cpus`/`--pids-limit`—confirming fail-closed resource enforcement in practice.

---

## 3. Controlled Comparative Results (`W5`–`W7`, Isolated Podman)

To compare architectures without executing untrusted third-party code on the host, we separated dependency acquisition into build-time container images and ran five pinned peers strictly offline (`--network=none`) across 36 frozen cases covering baseline/graph regression (`W5`), composite capability analysis (`W6`), and self-protection/partial evidence (`W7`). Unsupported capabilities were explicitly excluded (`N/A`) rather than scored as false negatives:

- **Within narrower structural baseline surfaces (`W5`):** `MCPRadar` (`5/12` sup, F1 `1.000`), `MCPSec` (`4/12` sup, F1 `1.000`), and `MSCC` (`3/12` sup, F1 `1.000`) performed accurately on the config/tool diffs they support; `MCTS` (`5/12`, F1 `0.667`) flagged removed and modified tools while emitting zero diff findings for newly added tools (`W5-01`). None of the five peers supported deployment-level role/trust-domain/policy graph regression (`W5-04..06`) or monotonic freshness/rollback governance (`W5-09`, `W5-11..12`).
- **On deployment-aware composite capability analysis (`W6`):** Capispect achieved `F1 = 1.000` (`12/12` supported, `2/2` uncertainty tracking) versus `0.000–0.333` across graph-capable peers (`MCPRadar` `0.333`, `MCP-Lattice` `0.286`, `MSCC` `0.000` on custom names / `11` paths on catalog-matched names, `MCTS` `0.000`; `MCPSec` unsupported). Role- and policy-blind peers triggered false positives on policy-mediated execution (`W6-12`) and benign public-docs + mailer (`W6-06`).

---

## 4. Real-World Empirical Study: 19 Live OSS Servers (`224` Real Tools)

Synthetic enterprise fixtures are convenient, but they suffer from an obvious threat to external validity: synthetic tools tend to carry explicit labels (`"payroll"`, `"SSN"`, `"outbound email"`). We therefore executed live isolated `discover --require-isolation` across **two real-world cohorts**:

- **Cohort 1 (8 Official/Industry Reference Servers, `80` Tools):** `mcp-server-fetch`, `mcp-server-git`, `mcp-server-time`, `@modelcontextprotocol/server-filesystem`, `@modelcontextprotocol/server-memory`, `@modelcontextprotocol/server-sequential-thinking`, `@modelcontextprotocol/server-everything`, and `@playwright/mcp`.
- **Cohort 2 (11 Independent Community-Authored PyPI/npm Servers, `144` Tools):** `duckduckgo-mcp-server`, `excel-mcp-server`, `mcp-obsidian` (Python), `mcp-pypi`, `mcp-shell-server`, `wikipedia-mcp`, `@wonderwhy-er/desktop-commander`, `@mauricio.wolff/mcp-obsidian` (TS), `@cyanheads/arxiv-mcp-server`, `duckduckgo-websearch`, and `mcp-server-commands`.

### Key Real-World Findings

1. **Zero `CS-003` Prompt-Injection False Positives Across `224` Production Tools (`0.0%` FPR):** Even with `CS-003 v1.1.0` Unicode Tag decoding, Variation-Selector smuggling detection, NFKC folding, and mixed-script homoglyph de-obfuscation enabled, zero legitimate tools, resources, or prompts triggered false prompt-injection alerts.
2. **Open-Ended Schemas Are the Norm (`93%` of Single-Server Findings):** `277` of `298` single-server findings across all 19 real servers were `CS-002` permissive-schema observations (missing `maxLength`, missing `additionalProperties: false`, unconstrained path/URL strings), showing that real MCP servers overwhelmingly defer input validation to runtime handlers rather than JSON Schema.
3. **Exposing and Closing the Synthetic-to-Real Lexical Gap (Cohort 1):** Before real-world calibration, Capispect's graph builder produced **`0` paths across all 6 Cohort 1 deployments**—even when `server-filesystem + mcp-server-git + mcp-server-fetch` or `server-filesystem + @playwright/mcp` shared a single role—because real domain-agnostic servers never use words like `"payroll"` or `"webhook"`. Calibrating `graph/builder.py` with epistemically uncertain (`Confidence.LOW`, `is_uncertain=True`) local file/repo read classification, URL-fetch/browser egress, and JS evaluation raised detection cleanly (`D1`: `7` paths; `D2` role-isolated: `0`; `D3` policy-mediated: `7/7` mitigated; `D4` filesystem+Playwright: `9` paths / `3` unconstrained `HIGH`; `D5` clean utility fleet: `0` paths / `0%` FP).
4. **Community MCPs Expose Genuine Lexical Ceilings (Cohort 2):**
   - **Verbose Cross-Tool Prose Boilerplate (`C4`):** `@wonderwhy-er/desktop-commander` embeds cross-tool usage advice mentioning shell/process tools inside nearly every tool description, causing both Capispect (`CS-005` + `182` graph paths) and `MCP-Lattice` (`233` L3 alerts) to over-classify benign helper tools (`write_pdf`, `give_feedback_to_desktop_commander`).
   - **Non-Standard Domain Verbs (`C2`, `C6`):** Community servers such as `excel-mcp-server` (`read_data_from_excel`) and `mcp-server-commands` (`run_process`: `"Run a process on this linux machine"`) evaded generic shell/file regexes across both Capispect and `MCPRadar`/`MCTS`/`MSCC`.
   - **Unexpected Reconnaissance Surfaces in "Utility" Servers (`C5`):** `mcp-pypi` exposes `scan_installed_packages` (local environment package inventory), producing `5` low-confidence paths when paired with `wikipedia-mcp`—showing why even developer/research utility MCPs warrant capability auditing.
5. **Real-World Competitor Divergence on Community Fleets (`C1`–`C6`):** `MCTS` matched `0/6` attack-chain templates despite emitting `14–135` per-tool findings; `MSCC` missed `5/6` community deployments outside its package catalog; `MCPRadar` missed `C3` (`mcp-obsidian-py + mcp-shell-server`) and emitted `0` graph edges; and `MCP-Lattice` alerted heavily on `6/6` deployments (`45–233` L3 alerts per fleet, including `50` on Wikipedia+ArXiv+PyPI).

---

## 5. Closed-Loop Two-Tier Policy Synthesis in Practice (`CAPISPECT-003`)

To move beyond detection into actionable remediation, Capispect implements `capispect synthesize` using a two-tier exact solver:
- **Tier 1 (Built-in, zero external deps):** Exact MRV branch-and-bound Weighted Hitting Set returning a Pareto-optimal trade-off frontier across `(disruption_cost, human_friction, change_count)`—surfacing both low-cost policy mediation (`require_mediation`) and low-friction least-privilege role splits (`split_role`)—while honoring hard `required_workflows` and emitting minimal UNSAT cores when constraints conflict.
- **Tier 2 (Optional `z3-solver`):** Weighted Partial MaxSAT via `z3.Optimize` with native Z3 `unsat_core()` extraction.

Every candidate plan is independently verified in **closed loop** via `simulate_counterfactual()`. Across all 6 real community fleets (`C1`–`C6`), Tier 1 and Tier 2 achieved **`6/6` (`100%`) status and exact optimal-cost parity** (`1–341 ms`). Crucially, on the first community run (`C1` and `C5`), closed-loop verification caught a genuine multi-change edge case where combining `SPLIT_ROLE` and `REVOKE_TOOL_ACCESS` on the same server left a same-server path active in the newly split role—leading directly to strict verified-only plan filtering.

---

## 6. Conclusion & Epistemic Boundaries

Testing Capispect against 19 real-world open-source MCP servers—especially 11 community-authored packages—proved far more informative than synthetic benchmarks alone. Deterministic protocol inspection, hardened container isolation, deployment-aware capability graphs, and closed-loop policy synthesis provide measurable, reproducible assurance advantages over flat per-server scanners—**provided their epistemic boundaries stay explicit**:
- Absence of findings never proves an MCP server is secure.
- Lexical capability heuristics have real ceilings against both verbose boilerplate prose and non-standard tool verbs; authoritative deployments should supply explicit `DeploymentContext.resource_classifications` and pair metadata analysis with static source and supply-chain checks.
- Synthesized policy proposals remain advisory candidates until enforced by an external runtime gateway or MCP host approval layer.

All code, schemas, frozen benchmarks, and containerized study harnesses are open-source (MIT License) at `https://github.com/ParkerFoundry/capispect`.
