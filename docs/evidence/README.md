# Test evidence

Raw job logs downloaded from GitHub Actions, kept so every result in `docs/TEST-REPORT.md` can be checked.

| Folder | What |
|---|---|
| `ci-2026-12-08/` | Run 48041721564 (commit c4e3d48): every job passed. One log per job, `jobs.tsv` (job, result, start, end, build machine) and `artifacts.tsv` (installer bundles with SHA-256). |
| `ci-2026-12-08/before-fixes/` | The failing jobs that found defects 8 to 11 in the test report. |
| `bots-2027-01-01/` | Bot defence live test (test report section 4.2.1): output of each step, lab script and simulated bots. |

Times in the logs are UTC. The screenshots in `docs/images/18-*.png` to `24-*.png` are rendered from these logs.
Live run: https://github.com/hksit/AttackGuard/actions/runs/48041721564
