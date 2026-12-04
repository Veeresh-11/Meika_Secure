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
- Added Playwright API smoke checks for `/health`, `/`, and `/openapi.json`, with test artifacts and a GitHub Actions run summary. Execution is manual and uses the same non-production host allowlist.
- No frontend source or frontend package was found during repository inspection. Browser UI automation (Selenium/Playwright browser flows) is deferred until a frontend is present; Playwright is currently used only as an API client.

## CI validation record — 2026-12-03

The following evidence is from GitHub Actions on the QE branch. Results are tied to the listed commit and must not be assumed to apply to later commits without rerunning the workflows.

| Check | Commit | Result | Evidence |
|---|---|---|---|
| API regression | `0271c688` | PASS | 28 tests passed; 90.13% total coverage; PostgreSQL and Redis readiness, DB bootstrap and isolated test DB bootstrap all passed |
| PR security gate | `0271c688` | PASS | Workflow security audit, dependency review, Gitleaks, Python quality checks and PR gate passed |
| Container build/runtime | `0d6dc08c` | PARTIAL | Image build, non-root identity, container startup, `/health` and SBOM generation passed |
| Container vulnerability scan | `0d6dc08c` | FAIL | Trivy still reported HIGH `setuptools` CVE-2025-47273 (detected version 70.3.0) despite the pip environment reporting 84.2.1 |
| Deep security gate | `0271c688` | FAIL | ZAP high/medium 0, Nuclei high/critical 0, pip-audit 0, OSV 0, Bandit medium/high 0, Schemathesis failures 0; Trivy image SARIF count was 232 |

### Follow-up changes after those results

- Corrected Redis readiness protocol framing; the API workflow subsequently passed.
- Aligned the deep Trivy image scan with the container workflow's `ignore-unfixed: true` policy so both gates use the same definition of blocking image CVEs.
- Added a conditional purge of the Debian `python3-setuptools` package because Trivy detected a separate 70.3.0 package despite pip reporting 84.2.1. The latest exact-head scan is pending; this change is not yet verified.
- The PR security gate's workflow audit, dependency review, secret scan and Python quality checks also passed again on commit `0d6dc08c`; the full PR gate was still running at the time of this record.

### Remaining execution requirements

- Performance/JMeter and Playwright workflows are manual and require `MEIKA_PERF_ALLOWED_HOST` plus an explicitly authorized non-production HTTPS target. They have not been dispatched without that target.
- No production endpoint, production database or existing local Docker resource has been used for these checks.
- Keep PR #15 as a draft until the latest exact-head container scan, deep security gate and PR gate all complete successfully and the final diff is reviewed.


## CI validation record — 2026-12-04

Latest completed pull-request run set before the runtime-image remediation, on commit `81b9474c13c360da32083a83fc7a93089f871adf`:

| Check | Run | Result | Evidence |
|---|---:|---|---|
| API regression | 47329813505 | PASS | PostgreSQL/Redis-backed API regression job completed successfully |
| PR security gate | 47329813532 | PASS | Quality score job passed; secret scan, dependency review, workflow security audit and critical Python lint passed |
| Container quality | 47329813434 | FAIL | Build, non-root check, startup/health smoke and SBOM passed; Trivy blocked on HIGH CVE-2025-47273 attributed to setuptools 70.3.0 |
| Deep security scan | 47329813436 | FAIL | Security gate failed. ZAP did not produce the expected JSON report and Nuclei output was rejected by the warning check; pip-audit and OSV reported zero vulnerabilities, and the deep Trivy image scan completed successfully |

### Container finding root-cause investigation

The container diagnostics confirmed that the image's installed setuptools distribution was 84.2.1, while pip's own bundled `vendor.txt` and `bom.cdx.json` listed a vendored setuptools 70.3.0. Trivy was inventorying that bundled component and reporting CVE-2025-47273. This explains the mismatch; it does not justify suppressing the vulnerability gate.

A follow-up remediation was committed on the QE branch:
- Remove pip, setuptools and wheel after installing application requirements, because package-management/build tooling is not needed by the application runtime.
- Remove the ensurepip bootstrap directory.
- Assert that pip and setuptools are absent from the final runtime image.
- Update container diagnostics to verify the runtime package-management tools are absent.

Remediation commit: `73e1a73b2c0d3b895b9c89ca01712dac3966087c`.

**Validation status:** the remediation has not yet been validated by a new GitHub Actions run. Do not mark the container vulnerability gate as passed until the exact remediation commit completes build, startup/health smoke, SBOM and Trivy checks successfully.

### Deep-scan and PR-gate follow-up

- The earlier PR gate run `47329301532` was superseded while its tests were running; the completed exact-head run `47329813532` passed.
- The deep scan still needs report-generation diagnosis for ZAP and Nuclei. Keep both checks blocking until their report and scanner-output handling is corrected and a full scan passes.
- Performance and Playwright workflows remain undispatched pending an explicitly authorized non-production HTTPS target and the `MEIKA_PERF_ALLOWED_HOST` repository variable.
