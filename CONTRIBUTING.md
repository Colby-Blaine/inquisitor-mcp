# Contributing to INQUISITOR

Thank you for your interest in contributing to **INQUISITOR**. All contributions must uphold the framework's deterministic, offline-first, and epistemically disciplined security principles.

## Standing Engineering Invariants

1. **Zero-LLM Core:** Core assessment, baseline comparison, capability graph analysis, gates, and reporting must remain 100% deterministic without requiring an LLM, GPU, or paid inference service.
2. **Untrusted Input Posture:** Treat all MCP metadata, schemas, configurations, source files, and protocol responses as untrusted adversarial input. Never execute server-provided text or instructions.
3. **Epistemic Discipline:** Preserve the explicit distinction between `confirmed_violation`, `suspected_weakness`, `informational`, and `indeterminate`, as well as between *potential reachability* and *observed exploitation*.
4. **Runtime Enforcer Isolation:** Never import from or couple to external runtime enforcement implementations; interoperability is strictly via versioned Draft 2020-12 JSON Schema contracts in `schemas/`.

## Rule Contribution Requirements

Every security rule added to `src/inquisitor/rules/` must include:
- Stable rule ID (`IQ-XXX`), semantic version, category, and rationale in `docs/RULE_CATALOG.md`.
- Explicit evidence requirements and `indeterminate` handling for missing evidence.
- Positive, negative, and edge-case unit tests in `tests/unit/`.
- Documented known limitations.

## Local Development Setup & Quality Gates

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"

# Required quality gates before opening a PR
.\.venv\Scripts\ruff.exe check src tests fixtures benchmarks scripts
.\.venv\Scripts\mypy.exe src
.\.venv\Scripts\pytest.exe -v
.\.venv\Scripts\python.exe benchmarks/run_benchmark.py --check
```

If you modify any versioned Pydantic output model, regenerate and commit updated JSON Schema contracts:

```powershell
.\.venv\Scripts\inquisitor.exe schemas export --output-dir schemas
```
