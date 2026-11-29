# zerobom Project Governance

## Maintainer Model
`zerobom` is an open-source security tool stewarded by the `zerobom-dev` maintainers under a streamlined Benevolent Dictator / Core Maintainer model designed for fast, high-assurance security engineering.

## Decision-Making
- **Routine fixes, docs, and parser/backend improvements:** Require approval from at least one core maintainer and clean passage of all automated CI checks (`ruff`, `mypy --strict`, `pytest` with branch coverage gates, offline deterministic benchmarks, and workflow/packaging verification).
- **Architectural changes and public schema updates:** Discussed in GitHub Issues or Pull Requests before breaking backwards compatibility on core contracts (`src/zerobom/models.py`, OSV output schemas, or `zerobom.backends` entry-point protocols).
- **Roadmap & prioritization:** Planned release milestones live in [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Security-Boundary Review Policy
Changes touching deterministic verification guarantees (`src/zerobom/verify/`), pinned-IP/SSRF network transport (`src/zerobom/_net.py`, `src/zerobom/ingest/fetcher.py`), SQLite persistence, or CI/release workflows (`.github/workflows/`, `action.yml`) require explicit maintainer sign-off and regression tests proving fail-closed behavior. Vulnerability reports follow [`SECURITY.md`](SECURITY.md).

## Cloud Plugin Maintenance
Optional cloud inventory connectors (`plugins/zerobom-aws`, `plugins/zerobom-gcp`, `plugins/zerobom-azure`) are versioned independently of core `zerobom` to keep core dependencies lean (`zerobom>=0.1.0,<0.2.0`) while sharing conformance contracts in `zerobom.backends`.
