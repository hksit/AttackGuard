# Test evidence

Raw job logs downloaded from GitHub Actions, kept so every result in `docs/TEST-REPORT.md` can be checked.

| Folder | What |
|---|---|
| `ci-2026-12-08/` | Run 48041721564 (commit c4e3d48): every job passed. One log per job, `jobs.tsv` (job, result, start, end, build machine) and `artifacts.tsv` (installer bundles with SHA-256). |
| `ci-2026-12-08/before-fixes/` | The failing jobs that found defects 8 to 11 in the test report. |
| `console-2026-12-08/` | Central console tests C1 to C16 (test report section 4.9): `1-setup.txt` to `9-speed.txt`, one per scenario, `10-unit-tests.txt`, `11-editions.txt` (from `run-editions.sh` with `pro-agent-standin.py`), and `run-evidence.sh`, the script that produced the others (console, 3 machines, one in its own network namespace). Secrets are replaced with `<token>`, `<code>` or `XXXX`. |

Times in the logs are UTC. The screenshots in `docs/images/18-*.png` to `24-*.png` are rendered from the pipeline logs, and `51-*.png` to `58-*.png` and `63-*.png` from the console outputs. `40-*.png` to `50-*.png` and `59-*.png` to `62-*.png` are screenshots of the web console taken in Chrome during the same run.
Live run: https://github.com/hksit/AttackGuard/actions/runs/48041721564
