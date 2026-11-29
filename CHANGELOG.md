# Changelog

All notable changes to ZAYNOR are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html):

- `MAJOR`: breaks ZAYNOR's public interface or evidence semantics
  (CLI surface, sealed-result contract, manifest or seal format).
- `MINOR`: adds functionality in a backward-compatible manner
  (new commands, roles, evidence profiles, framework annotations).
- `PATCH`: backward-compatible bug fixes and documentation changes.

Entries are grouped per release under `Added` / `Changed` / `Fixed` /
`Security` / `Removed`, newest first. The authoritative history remains
the git log; this file curates it.

## [Unreleased]

### Added

- Linux and Windows targets for the binary importers (ADR 0005). The shared
  offline package header takes a per-importer target-system allowlist,
  FreeBSD-only by default, so the FreeBSD and rootkit-scanner importers are
  unchanged. PE triage now reads the Rich header (with checksum validity),
  imports and delay imports, exports with forwarders, CodeView/REPRO debug
  entries, TLS callbacks, resources with version information, the overlay,
  certificate entries and a recomputed header checksum; ELF triage adds the
  entry-point section, loader-versus-section-table consistency, GNU version
  needs, GNU ABI tag and build ID, and Linux `.modinfo`. Every binary gets
  positional ASCII and UTF-16LE strings.
- Binary importers on the offline evidence contract (ADR 0005).
  `tools/binary_static/` performs static, read-only triage of acquired
  binaries with stdlib-only, bounds-checked ELF and PE parsers: one
  observation per binary keyed by content digest, exact byte histograms with
  decimal entropy, sections, segments, dynamic dependencies, symbols, notes,
  PE headers and certificate-table location, plus optional YARA matching with
  the ruleset frozen as method and non-deterministic YARA modules rejected.
  `tools/binary_analysis_reports/` imports reports from an upstream
  binary-analysis pipeline as `tool_reported` results with declared, unverified
  execution environment. Both stay `analysis_unsupported`; a guard test pins
  the vendored VIGÍA facts a future adapter would depend on.

- Offline FreeBSD evidence and rootkit-scanner report importers
  (`tools/freebsd_evidence/`, `tools/rootkit_scanner_reports/`) with a
  shared bounded staging contract. They preserve digest-verified originals,
  provenance, lineage, typed observations, unknowns, and limitations through
  the existing case freezer. Strict JSON package loaders, canonical frozen
  package records, and `python -m` entrypoints make both boundaries usable from
  an acquisition directory. Scanner labels remain tool observations and the
  bundle reports `analysis_unsupported` until a calibrated VIGIA adapter is
  validated (ADR 0004).
- Demo lab: local, fully synthetic DFIR and AIOps demonstration
  environments feeding the existing `freeze` / `analyze` / `audit`
  pipeline (`docs/demo-lab/README.md`). DFIR path: adapted
  Velociraptor evidence collector (`tools/velociraptor/`) with
  `MockTransport`/`RestTransport`, canonical `window_hash` in lockstep
  with `hybrid_integrations`, collection manifest and custody, the
  `INC-2026-DEMO-001` lab under `scenarios/`, and `scripts/demo_dfir.py`
  (offline replay + live transport). AIOps path: docker-compose
  observability stack (OTel Collector, Prometheus, Loki, Tempo, Grafana)
  with every host-published port loopback-bound (lab-only exposure),
  a synthetic service with fault injection, and an incident aggregator
  (`tools/aiops/`) that correlates alert clusters by service,
  environment, and time window into evidence bundles
  (`tools/aiops/aggregator/`, `scripts/demo_aiops.py`); AIOps evidence
  calibration is documented in ADR 0003
  (`docs/adr/0003-aiops-evidence-profile-calibration.md`).
- Demo-lab tests (`tests/test_velociraptor_adapter.py`,
  `tests/test_aiops_aggregator.py`) and `scripts/run_lab_tests.py`, a
  dependency-free runner (pytest when installed, stdlib fallback) shared
  by CI, pre-commit, and contributors.
- CI: ruff scope widened to `tools/`, and a `demo-lab smoke` job running
  both offline demos through the real pipeline with sealed-verdict
  assertions. `.pre-commit-config.yaml` gains local `py-compile` and
  `lab-tests` hooks. `AGENTS.md` section 5 verification commands updated.

- SDLC gate: `scripts/commitlint.py` (stdlib-only Conventional Commits
  validator, no Node required), installed as the `commit-msg` hook by
  `scripts/install-hooks.sh`, with the pre-gate history it grandfathers
  listed in `.commitlint-allowlist`.
- SDLC config: `[tool.ruff]` / `[tool.black]` / `[tool.mypy]` /
  `[tool.pytest.ini_options]` / `[tool.coverage.*]` sections in
  `pyproject.toml`, plus a `[project.optional-dependencies]` `dev` extra
  (`pip install -e ".[dev]"`), and a network-independent
  `.pre-commit-config.yaml` scoped to files this repo owns.
- SDLC docs: commit, hook, and release workflow in `CONTRIBUTING.md` /
  `CONTRIBUYENDO.md`; verification commands in `AGENTS.md` section 5.
- SDLC gate: `scripts/docs_check.py` (stdlib-only docs-sync gate). A code
  change under a `DOCS_MAP` rule must update the docs that contract it in
  the same branch; enforced by the `pre-push` hook over the pushed range
  and by a `docs-sync` CI job on PRs and on direct pushes to `main`.
  Deliberate per-rule exemptions via a `Docs-Waiver: <rule-id> <reason>`
  trailer in the final paragraph of the commit message (only trailer
  position counts — an illustrative line mid-body is not a waiver);
  gate semantics and trailer parsing tested in `tests/test_docs_check.py`.

### Fixed

- CI: the `ruff + commitlint self-test` job rejected commit `75b8c29`
  ("results: publish process hollowing run artifacts"), which predates the
  Conventional Commits gate; its header is now grandfathered in
  `.commitlint-allowlist`, the mechanism the gate already documents.
- CI: the `demo-lab smoke` job's stdlib pytest shim
  (`scripts/run_lab_tests.py`) now supports `pytest.raises(..., match=)`
  and raises `AssertionError` when a `raises` block exits without an
  exception, matching pytest semantics instead of silently passing.

## [0.1.0] - 2026-09-17

First tagged release: everything on `main` up to and including the
red-team round 18 audit report. The project has no earlier tags; this
release baselines the post-project-sprint tree as `0.1.0` (pre-1.0 API:
`MINOR`/`PATCH` discipline applies, `MAJOR` stays `0` until the sealed
contracts stabilize).

### Added

- Postmortem DFIR pipeline: `freeze` / `analyze` / `audit` over an
  already-declared incident and already-collected evidence, with a
  SHA-256 case manifest, a manifest-bound Mode 1 snapshot, and a sealed
  `ZaynorAuthoritativeResult` (`MALICE | ABSTAIN | UNKNOWN | BENIGN |
  SUSPICION`).
- VIGIA integration: vendored deterministic engine
  (`vendor/vigia_engine/`), subprocess Mode 1 executor, local MCP client
  to VIGIA's bridge, and the `ZaynorMode1Adapter` translation boundary.
- Authority architecture: narrator-only local LLM (Ollama) behind
  `AuthorityGuard` and the hallucination gate; policy-gated agent roles
  (`MENTOR`, `INVESTIGATOR`, `DISPATCHER`, `FLEET_COMMANDER`,
  `DETECTION_ENGINEER`); read-only tool registry; evidence sandbox.
- Tamper-evidence: dual hash chain with optional HMAC anchor
  (`audit_log.py`, `hmac_chain.py`, `investigation_log.py`), Argentina
  timestamps, `CONSULT` sealed-package view.
- Annotations (never authoritative): MITRE ATT&CK / D3FEND enrichment,
  NIST context, candidate Sigma rules (`experimental`), proposed
  response-action matrix (`PROPOSED`, never executed).
- Interfaces: `zaynor` CLI (`replay`, `detect`, `case`, `freeze`,
  `analyze`, `audit`, `chat`, `serve`, `report`, `consult`, `hunts`,
  `models`), optional FastAPI surface, `md`/`html`/`pdf` reports, and
  the Next.js frontend (`frontend/`).
- Corpus and demo: `INC-2026-DEMO-001` scenario, `casos/` case corpus,
  `scenarios/` fixtures, published architecture page.
- OpenTelemetry spans over the postmortem pipeline (optional
  `[telemetry]` extra; hash chain untouched when absent).

### Security

- Arena red-team remediation; rounds of adversarial audits under
  `docs/red-team/` (rounds 2-18, Claude and Codex auditing each other).
- Path traversal, symlink-escape, TOCTOU, and adversarial-evidence
  hardening across the freezer, snapshot, executor, and tool layers.

[Unreleased]: https://github.com/annatchijova/zaynor/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/annatchijova/zaynor/releases/tag/v0.1.0
