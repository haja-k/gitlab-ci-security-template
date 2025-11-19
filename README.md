# Security CI Suite (`ci-secure`)

## Badges

![GitLab CI](https://gitlab.com/haja-k/gitlab-ci-security-template/badges/main/pipeline.svg)

This folder contains a modular security pipeline decoupled from any single product repository. It centralizes code scanning, dependency analysis, secret detection, dynamic application security testing (DAST), and unified reporting. It is designed for reuse across multiple projects with minimal changes.

---
## 1. Goals
- Provide repeatable, isolated security stages
- Generate human-friendly HTML dashboards consolidating tool outputs
- Fail-safe: most jobs are `allow_failure: true` to avoid blocking delivery while still surfacing issues
- Easy extension by adding new jobs or swapping scanners

---
## 2. High-Level Flow
```mermaid
flowchart LR
  checkout[Repository Checkout] --> gitleaks[Gitleaks Secret Scan]
  checkout --> trufflehog[Trufflehog Secret Scan]
  checkout --> trivy[Trivy Dependency Scan]
  checkout --> semgrep[Semgrep SAST]
  checkout --> sonar[SonarQube (optional)]
  checkout --> zap[ZAP DAST]
  gitleaks --> dashboard[Generate Unified Dashboard]
  trufflehog --> dashboard
  trivy --> dashboard
  semgrep --> dashboard
  sonar --> dashboard
  zap --> dashboard
```

If Mermaid is not rendered in your viewer, ensure Markdown preview supports Mermaid or use an alternative renderer (e.g., GitLab, GitHub with extensions, or VS Code + Mermaid plugin).

---
## 3. Stages Overview
| Stage | Purpose | Parallelism | Exit Blocking | Typical Duration |
|-------|---------|-------------|---------------|------------------|
| `gitleaks-scan` | Detect committed secrets (Gitleaks + Trufflehog) | Parallel jobs | No (allow_failure) | ~5–30s |
| `dependency-scan` | SBOM + vuln enumeration (Trivy) | Single job | No | ~10–60s |
| `sast-scan` | Static code analysis (Semgrep, SonarQube) | Parallel | No | ~20–120s |
| `dast-scan` | Runtime / external target probing (ZAP) | Single job | No | 2–15m (mode-dependent) |
| `security-report` | Aggregation & HTML dashboard | Needs upstream | No | ~5–20s |

---
## 4. Job Matrix
| Job | Tool / Image | Key Script / Command | Outputs / Artifacts | Failure Policy | Notes |
|-----|--------------|----------------------|---------------------|----------------|-------|
| `secret_leaks` | `zricethezav/gitleaks` | `gitleaks detect --source=$(pwd)` | `leaks-report.json` | `allow_failure: true` | Fast JSON list of suspected secrets |
| `trufflehog` | `trufflesecurity/trufflehog` | `trufflehog filesystem . --no-update --only-verified --json` | `trufflehog-report.json` | `allow_failure: true` | If empty (0 bytes) → no verified secrets found |
| `trivy_dependencies` | `aquasec/trivy` | `trivy fs . --scanners vuln` | `trivy-deps-report.json` | `allow_failure: true` | Provides dependency vulnerabilities; empty JSON stub if none |
| `semgrep_sast` | `returntocorp/semgrep` | `./ci-secure/semgrep_scan.sh full` | `gl-semgrep-sast-report.json`, `semgrep-report.html`, raw/log files | `allow_failure: true` | Rule packs: security-audit, OWASP Top 10, CWE Top 25, JS, Python |
| `sonarqube_scan` | `sonarsource/sonar-scanner-cli` | `sonar-scanner ...` | Sonar cloud/server metrics (not artifacted here) | `allow_failure: true` | Optional; quality gate set to non-blocking |
| `zap_scan` | `alpine` + installed tools | `./ci-secure/zap_scan.sh` | `zap-security-report.html`, `response.json` | `allow_failure: true` | Modes: baseline, quick, full |
| `security_dashboard` | `alpine` | `./ci-secure/generate_security_dashboard.sh` | `security-dashboard.html`, `comprehensive-security-report.json` | `allow_failure: true` | Embeds all findings directly, no external navigation needed |

---
## 5. Detailed Script Behavior
### 5.1 `semgrep_scan.sh`
- Cleans previous artifacts
- Runs Semgrep with multiple predefined public rule packs
- Excludes test, build, vendor, doc, lock, and minified assets to reduce noise
- Produces: raw JSON (`semgrep-raw.json`), GitLab-compatible SAST JSON (`gl-semgrep-sast-report.json`), Markdown & rich HTML report with collapsible details
- Severity classification: ERROR / WARNING / INFO

### 5.2 `zap_scan.sh`
- Parameterized via env vars: `TARGET_URL`, `ZAP_API_URL`, `SCAN_MODE`
- Performs health check; initiates scan via custom API endpoint
- Graceful degradation: creates fallback HTML if scan or download fails
- Validates report size; flags suspiciously small outputs
- Supports baseline/quick/full scanning strategies

### 5.3 `generate_security_dashboard.sh`
- Aggregates Semgrep, Trivy, Gitleaks, (ZAP) findings
- Uses dynamic severity badges and collapsible details per finding
- Embeds all sanitized content into a single `security-dashboard.html`
- Produces a lightweight `security-summary.json` with counts for automation
- HTML includes responsive layout and summarization cards

### 5.4 (Implicit) Trivy Command
- Builds vulnerability list from `trivy-deps-report.json`
- Populates severity counts (CRITICAL / HIGH) for dashboard summary

### 5.5 Gitleaks / Trufflehog
- `gitleaks`: broader detection (may include noise); always logs findings JSON
- `trufflehog`: using `--only-verified` filters out unverified hits; an empty file == no verified leaks

---
## 6. Variables & Configuration
| Variable | Source | Used By | Purpose | Default / Example |
|----------|--------|---------|---------|-------------------|
| `TARGET_URL` | Main `.gitlab-ci.yml` | `zap_scan` | Target URL for DAST | `https://staging.example.com/app` |
| `ZAP_API_URL` | Main `.gitlab-ci.yml` | `zap_scan` | REST API endpoint for ZAP orchestration | `http://zap-security-service:5000` |
| `SCAN_MODE` | Main `.gitlab-ci.yml` | `zap_scan` | DAST depth (baseline/quick/full) | `baseline` |
| `SEMGREP_SEND_METRICS` | Job vars | `semgrep_sast` | Disables telemetry | `off` |
| `SEMGREP_SKIP_DOCKER_CHECK` | Job vars | `semgrep_sast` | Bypasses Docker check overhead | `1` |
| `LANG` | Job vars | `semgrep_sast` | Locale for consistent output | `C.UTF-8` |
| `GIT_DEPTH` | Job vars | `sonarqube_scan` | Ensures full history for analysis | `0` |
| `SONAR_USER_HOME` | Job vars | `sonarqube_scan` | Caches scanner dependencies | `${CI_PROJECT_DIR}/.sonar` |

---
## 7. Artifacts & Retention
| Artifact | Producer Job | Retention | Purpose |
|----------|--------------|-----------|---------|
| `leaks-report.json` | `secret_leaks` | 30 days | Secrets candidates list |
| `trufflehog-report.json` | `trufflehog` | 30 days | Verified secrets (may be empty) |
| `trivy-deps-report.json` | `trivy_dependencies` | 30 days | Dependency vulnerabilities / SBOM subset |
| `gl-semgrep-sast-report.json` | `semgrep_sast` | 30 days | GitLab SAST integration JSON |
| `semgrep-report.html` | `semgrep_sast` | 30 days | Human-readable code findings |
| `semgrep-raw.json` | `semgrep_sast` | 30 days | Raw Semgrep output for tooling |
| `zap-security-report.html` | `zap_scan` | 30 days | DAST scan results (HTML) |
| `response.json` | `zap_scan` | 30 days | API interaction + metadata |
| `security-dashboard.html` | `security_dashboard` | 30 days | Unified consolidated view |
| `comprehensive-security-report.json` | `security_dashboard` | 30 days | Machine-friendly combined summary |

---
## 8. Dashboard Composition Flow
```mermaid
sequenceDiagram
  participant S as Semgrep
  participant T as Trivy
  participant G as Gitleaks
  participant Z as ZAP
  participant D as Dashboard Script
  S->>D: gl-semgrep-sast-report.json
  T->>D: trivy-deps-report.json
  G->>D: leaks-report.json
  Z->>D: zap-security-report.html (optional)
  D->>D: Merge + sanitize + badge mapping
  D->>User: security-dashboard.html + summary JSON
```

---
## 9. Extending the Pipeline
| Action | How | Example |
|--------|-----|---------|
| Add new scanner | Create script + job in `.ci-security.yml` stage | `bandit_scan` in `sast-scan` |
| Adjust severity handling | Modify `generate_security_dashboard.sh` counters | Add MEDIUM badge section |
| Change target URL | Modify variable in main `.gitlab-ci.yml` | `TARGET_URL: https://staging.example.com` |
| Add blocking gate | Remove `allow_failure: true` from chosen job | Block deploy on secrets |
| Add vulnerability thresholds | Post-process JSON in dashboard script | Fail if CRITICAL > 0 |

---
## 10. Troubleshooting
| Symptom | Cause | Resolution |
|---------|-------|-----------|
| `trufflehog-report.json` empty (0 bytes) | No verified secrets | Remove `--only-verified` to view all candidates |
| `zap-security-report.html` tiny (<100 bytes) | Download failed or fallback | Check `response.json` for error; verify `ZAP_API_URL` health |
| Semgrep produces zero results unexpectedly | Aggressive exclusions | Review exclusion patterns or rule packs |
| Trivy shows zero results but file exists | No vulnerabilities found | Validate with `docker run aquasec/trivy fs .` locally |
| Dashboard missing a section | Upstream artifact not present | Confirm job ran and was not skipped by rules |

---
## 11. Security Philosophy
- Non-blocking by default: encourages frequent scanning without pipeline friction
- Explicit artifacts: each tool output retained for audit trails
- Aggregated HTML: lowers cognitive load vs multiple downloads
- Config-driven: variables centralized in root CI file for portability

---
## 12. Quick Reference Commands
Run an isolated Semgrep scan locally (Docker):
```bash
docker run --rm -v "$(pwd)":/src returntocorp/semgrep semgrep \
  --config=p/security-audit --config=p/owasp-top-ten --json --output=semgrep-local.json /src
```
Trivy quick vulnerability scan:
```bash
docker run --rm -v "$(pwd)":/work aquasec/trivy fs /work --scanners vuln
```

---
## 13. Future Enhancements (Ideas)
| Enhancement | Benefit |
|-------------|---------|
| Add SARIF export for aggregators | IDE + GitLab Code Quality integration |
| Add license compliance job | Detect restrictive OSS licenses |
| Integrate container image scan | Cover runtime packaging (e.g. `trivy image`) |
| Threshold-based pipeline fail | Enforce security baselines (e.g. no CRITICAL) |
| Slack / Teams webhook notifications | Real-time stakeholder visibility |

---
## 14. Glossary
| Term | Meaning |
|------|---------|
| SAST | Static Application Security Testing (code-level) |
| DAST | Dynamic Application Security Testing (runtime/HTTP) |
| SBOM | Software Bill of Materials |
| CWE | Common Weakness Enumeration classification |
| OWASP Top 10 | Industry standard web app risk taxonomy |

---
## 15. Ownership & Maintenance
| Area | Owner (suggested) | Review Cadence |
|------|-------------------|----------------|
| Rule packs (Semgrep) | Security Engineering | Quarterly |
| Dependency scanning | Platform / DevOps | Monthly |
| Dashboard script | Security Engineering | Quarterly |
| DAST target URLs | AppSec + Release Mgmt | Per environment change |

---
### Final Note
All components are intentionally decoupled. To adopt in another repository:
1. Copy `ci-secure/` folder.
2. Add `include: - local: 'ci-secure/.ci-security.yml'` to root `.gitlab-ci.yml`.
3. Set or override variables (`TARGET_URL`, `ZAP_API_URL`, `SCAN_MODE`, etc.).
4. Optionally remove jobs you do not need (e.g., SonarQube) or add new scanners.
5. Review exclusions in `semgrep_scan.sh` to fit your code layout.

No project-specific assumptions remain; this suite focuses purely on security automation.

---
**End of README**
