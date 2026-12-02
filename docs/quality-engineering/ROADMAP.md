# Meika Quality Engineering & DevSecOps Programme

## Objective

Build one coordinated quality programme around the existing Meika backend and security gates. Keep specialist workflows separate so fast pull-request checks remain fast and failures are attributable.

## Verified baseline (repository inspection)

| Area | Current evidence | Decision |
|---|---|---|
| Python backend tests | pytest, pytest-cov, pytest-mock | Retain as primary unit/regression suite |
| API contract/security tests | Schemathesis, Hypothesis, HTTPX | Retain; make contract results a distinct quality signal |
| Static/security checks | Bandit, pip-audit, CodeQL, Semgrep, Gitleaks, Trivy | Retain existing gates; do not duplicate |
| Dynamic/API scanning | OWASP ZAP and Nuclei in deep scan | Retain as scheduled/manual deep checks |
| Container usage | Docker used by CI scanners and Redis; PostgreSQL service container | Add application image build only after a supported Dockerfile exists |
| Browser UI automation | No Playwright, Cypress, Selenium or TestNG configuration verified | Defer until a UI application and stable test environment exist |
| Java API automation | No Java/RestAssured/JUnit project verified | Do not add a second language solely to duplicate existing API tests |
| Performance testing | Existing PR workflow has a performance smoke step; no JMeter/Gatling suite verified | Add a separately triggered JMeter workload with explicit target allowlisting |
| Kubernetes | No Kubernetes manifests or deployment configuration verified | Defer until deployment topology/manifests exist |

## Workflow layout

- `.github/workflows/pr-security-gate.yml` — fast, blocking PR checks (retain).
- `.github/workflows/meika deep security scan.yml` — deeper security and API scanning (retain).
- `.github/workflows/meika-quality-api.yml` — focused API regression/contract quality (next implementation).
- `.github/workflows/meika-quality-performance.yml` — manual/scheduled JMeter tests against an allowlisted non-production target (next implementation).
- `.github/workflows/meika-quality-container.yml` — image build, SBOM and container checks after app containerization exists.
- `.github/workflows/meika-quality-ui.yml` — Playwright browser tests after a frontend exists.

## Delivery order

1. **Baseline and API quality:** preserve pytest as source of truth; separate API regression/contract reporting from the deep scanner without weakening current gates.
2. **Performance:** add JMeter smoke/load profiles with conservative defaults, explicit target allowlisting, bounded duration/concurrency and artifact reports. Never run load tests against production.
3. **Container:** introduce a reproducible application Dockerfile, non-root runtime, health check, image SBOM and vulnerability scan; only then add container CI.
4. **UI:** identify/build the supported frontend, then add Playwright tests for login, WebAuthn UX, tenant boundaries and critical workflows. Add Selenium only if a concrete browser-compatibility requirement justifies it.
5. **Kubernetes:** add manifest validation and deployment smoke tests only when Kubernetes deployment artifacts exist.
6. **Unified reporting:** publish JUnit/coverage, contract, performance and security artifacts with a single summary job. Keep severity gates blocking and avoid duplicating existing scanners.

## Safety and merge policy

- Work on this dedicated branch; do not modify `main` directly.
- Do not run performance tests against production or arbitrary public targets.
- Use ephemeral CI databases/services only; no production migrations or data.
- Pin third-party actions and tool versions; least-privilege workflow permissions.
- Merge only after exact-head CI passes and the resulting diff is reviewed.
- Do not claim a framework is implemented until its tests run successfully in CI.


## Implementation update

- Added a focused API regression workflow using existing pytest auth tests and ephemeral PostgreSQL/Redis services.
- Added a bounded JMeter smoke plan and manual workflow. Execution requires the repository variable `MEIKA_PERF_ALLOWED_HOST` and explicit authorization for a non-production HTTPS target.
- Added a non-root Python 3.11 FastAPI Docker image, build/Trivy/SBOM workflow, and secret-aware `.dockerignore`.
- Added Playwright API smoke checks for `/health`, `/`, and `/openapi.json`, with JUnit/HTML artifacts and a GitHub Actions run summary. Execution is manual and uses the same non-production host allowlist.
- No frontend source or frontend package was found during repository inspection. Browser UI automation (Selenium/Playwright browser flows) is therefore deferred until a frontend is present; Playwright is currently used only as an API client.
- None of these workflows has been run in GitHub Actions yet. File commits and read-back are not test execution evidence.
