# Adjacent Research & Engineering Landscape Beyond MCP

**Campaign:** `CAPISPECT-002` (Phase I — Section 3.1)  
**Date:** `2026-12-16`  
**Purpose:** Situate Capispect's specialized architecture within established security disciplines beyond MCP-specific tooling, ensuring Capispect does not claim novelty for well-established graph, policy, or supply-chain security foundations.

---

## 1. Why MCP-Specific Prior Art Is Insufficient

Evaluating Capispect exclusively against 2025–2026 MCP scanners risks mistaking the adaptation of well-known security foundations to MCP for fundamental research novelty. Every major pillar of Capispect's specialized roadmap—deployment-aware capability graphs, policy-constrained reachability, counterfactual change impact, cryptographic baseline governance, and candidate policy synthesis—draws on mature, decades-old security research.

---

## 2. Adjacent Disciplines & Foundational Prior Art

### 2.1 Cloud IAM & Formal Policy Verification
- **AWS Zelkova & IAM Access Analyzer (Backes et al., FMCAD 2018):** Translates JSON IAM/resource access policies (including wildcards, string patterns, conditions, and principals) into SMT constraints solved by Z3/CVC5 and string automata, answering global reachability and **policy-inclusion/regression** questions (e.g., *"Does proposed policy $P'$ grant strictly less or more access than approved baseline $P$?"*).
- **Cedar Policy Language & Automated Reasoning (Cutler et al., OOPSLA 2024):** Expressive, analyzable authorization language with formal equivalence/subsumption checks enabling counterfactual *"what-if"* policy verification prior to deployment.
- **Relevance to Capispect:** Directly informs Capispect's Phase VI counterfactual analysis (`capispect simulate`) and Phase VII policy synthesis research (`docs/POLICY_SYNTHESIS_RESEARCH.md`). Capispect's current fixed-pattern capability graph is substantially simpler than full SMT policy verification, making formal comparison and bounded reference-oracle checking (Phase III) essential before adding complexity.

### 2.2 Authorization Graphs, Cloud Reachability & Attack Graphs
- **AWS Tiros (Backes et al.):** Models VPC network topologies, security groups, route tables, and NACLs symbolically (using graph-augmented SMT solvers such as MonoSAT) to prove reachability without live packet probing.
- **Enterprise Authorization & Identity Attack Graphs (BloodHound, Cartography, Wiz/Cloud Graph engines, MulVAL — Ou et al., USENIX Security 2005; Sheyner et al., IEEE S&P 2002):** Represent principals, roles, resources, trust boundaries, and delegated privileges as directed graphs to identify multi-hop escalation or lateral-movement paths.
- **Relevance to Capispect:** Capispect's composite capability graph adapts authorization/attack-graph modeling to **AI agent deployments** where MCP servers act as delegated capability providers mounted into an agent role. Unlike deterministic network/IAM graphs, however, MCP server capabilities are partially inferred from untrusted natural-language descriptions and JSON schemas—requiring explicit epistemic uncertainty (`is_uncertain`, `missing_evidence`) rather than claiming mathematical proof of exploitability.

### 2.3 Capability-Based Security & Information-Flow Control (IFC)
- **Object-Capability (ocap) Model (Dennis & Van Horn 1966; Miller 2006) & Confused Deputy Problem (Hardy 1988):** Establishes that ambient authority enables unprivileged inputs to trick privileged components into misusing authority—precisely the structural root cause of indirect prompt injection across multi-server MCP fleets.
- **Static & Lattice Information-Flow Security (Denning 1976; Sabelfeld & Myers 2003; CaMeL — Debenedetti et al. 2025):** Formalizes confidentiality and integrity lattices (untrusted input $\rightarrow$ sensitive data $\rightarrow$ external egress) and non-interference policies.
- **Relevance to Capispect:** Explains why Capispect separates **modeled potential authority reachability** (static capability graph) from **observed runtime dataflow** (runtime enforcement/taint).

### 2.4 Infrastructure-as-Code (IaC) Policy & Pre-Merge Counterfactual Analysis
- **Open Policy Agent (OPA) / Rego, Conftest, Checkov, Terraform Plan Diffing:** Evaluate declarative deployment manifests offline in CI before infrastructure mutations occur, gating merges on policy regressions and structural diffs.
- **Relevance to Capispect:** Capispect's Phase VI counterfactual analyzer (`capispect simulate --baseline ... --changes ...`) brings IaC `plan`-style pre-merge impact analysis to MCP fleet deployments (adding servers, reassigning roles, altering destination policies, or shifting trust domains).

### 2.5 Software Supply-Chain Attestations & Update Security
- **The Update Framework (TUF — Samuel et al., CCS 2010; Kuppusamy et al.):** Formally distinguishes **integrity** (hashes), **authenticity** (signatures), **freshness** (expiring timestamps against freeze attacks), and **rollback resistance** (monotonic version/snapshot metadata verified against trusted client-side root/prior state). Crucially, TUF proves that *a valid signature alone never prevents rollback or freeze attacks without trusted external/local state*.
- **in-toto (Torres-Arias et al., USENIX Security 2019), SLSA Provenance, & Sigstore (Fulcio/Rekor):** Standardizes signed attestations binding artifacts to build/review steps, identities, and transparency logs.
- **Relevance to Capispect:** Directly guides **Phase IV Authenticity**: Capispect must separate hash integrity, Ed25519 signature authenticity, approval authority, freshness expiry, and externally anchored rollback resistance (`TrustedBaselineState`), rather than conflating signed baselines with rollback immunity.

### 2.6 Multi-Scanner Evidence Correlation & Vulnerability Governance
- **OASIS SARIF 2.1.0, DefectDojo, GitHub Code Scanning, OCSF:** Standardize ingesting heterogeneous static/dynamic scanner findings while preserving original tool provenance, rule IDs, and deduplication without overwriting source ground truth.
- **Relevance to Capispect:** Guides **Phase V Confluence**—positioning Capispect to ingest SARIF 2.1.0 and structured JSON outputs from specialized MCP scanners while maintaining strict epistemic boundaries (imported observations never automatically become `confirmed_violation` or gain policy/approval authority).

### 2.7 Automated Hardening & Least-Privilege Policy Synthesis
- **Attack-Graph Hardening via Minimum Cuts & Integer Linear Programming / MaxSAT (Noel et al.; Poolsappasit et al.; Homer & Ou; Grasp serverless IAM synthesis):** Formulates security remediation as finding a minimum-cost set of edge/permission cuts that eliminates all prohibited paths while preserving a required set of legitimate workflow paths.
- **Relevance to Capispect:** Forms the technical basis of **Phase VII Policy Synthesis Research** (`docs/POLICY_SYNTHESIS_RESEARCH.md`).

---

## 3. Engineering Implications for `CAPISPECT-002`

1. **No False Novelty Claims:** Capispect's mechanisms are purposeful **domain adaptations** of established authorization-graph, TUF update-security, IaC pre-merge simulation, and SARIF correlation principles to MCP agent infrastructure—not newly invented mathematical theories.
2. **Build vs. Integrate Discipline:**
   - **Use standard cryptographic libraries** (`cryptography` Ed25519) and **standard interchange schemas** (SARIF 2.1.0, JSON Schema Draft 2020-12) rather than inventing bespoke primitives.
   - **Ingest rather than duplicate** specialized scanners (`cisco-mcp-scanner`, `mcpradar`, `snyk/agent-scan`, `mcp-aegis`).
   - **Verify model correctness** with an independent exhaustive reference oracle (Phase III) before expanding graph reasoning into counterfactual simulation (Phase VI) and future policy synthesis (Phase VII).
