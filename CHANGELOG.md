# Changelog

## Unreleased: one research gap (branch `gap1-focus`, 2026-12-06)

The project now addresses one research gap: probes a malicious server can
recognise. Update checking (the former Gap 2) is removed from the product,
the attack server, the evaluation and the documentation. The two-gap version
stays on `main` and `gap2-residue`, and its results stay in the git history.
No Gap 1 result changes, and no frozen file is edited.

* Product: `verify --update-check`, residue rules (`residue.py`), the
  declaration differ (`declared_diff.py`) and the dashboard's update panel
  are removed. The workflow is approve, protect, re-check, respond.
* Attack server: releases `v1n`/`v2` and covers `C0`-`C3` are removed. It
  always advertises the definitions every result was measured against (hash
  `6805aff88dcf676e`, still checked by `attacker selftest`). Menu tests 9-12
  are removed; tests 1-8 are unchanged. Scenario files that still carry
  `release` or `cover` load as before, with those keys ignored.
* Evaluation: the update sweep (`rq3u`), the real-upgrade runs (`real`), H3b
  and H3c are removed with their result folders (`rq1/`, `rq3u/`,
  `followup/h3b/`, `followup/h3c/`). `real_envs.py` and `real_servers.json`
  stay: they hold the approved real-server list and build their environments.
  The 17 update columns leave `ExperimentRow`; results files written before
  this still carry them, empty, and stay readable and resumable.
* `tables.md` is regenerated: Tables 1-7, H1 and H2 with their follow-ups,
  and the validation claims.

## Housekeeping after 1.1.0 (2026-11-20 to 2026-11-24)

No change to detection, scoring or any measured result.

* `init` now wires each server in protect mode (`run --in-session`), so a client
  onboarded with it gets in-session verification and the real-call guard, as
  the workflow describes. Before a server has a keyed baseline its proxy only
  relays and logs.
* `verify` output: the definition line now says it covers names, descriptions
  and input schemas, and the update line says it also covers output schemas
  and annotations; together they no longer read as a contradiction.
* `eval_results/tables.md` lists H2c and H3c in Table 11.
* Documentation: README brought up to 1.1.0; a current `docs/CODE_GUIDE.md`;
  the viva runbook's answers corrected; earlier working documents moved to
  `docs/archive/`; `run_exp2_when_ready.py` moved to `scripts/`.

## 1.1.0 (2026-11-16)

The scope-frozen release. One workflow, defaults chosen from the measured
results, and the design iterations that followed the failed hypotheses.

### Product (`Driftsentry/`)

* One workflow, shown in `driftsentry --help`: approve (`baseline`), protect
  (`run --in-session`), check updates (`verify --update-check`), respond.
  Development labels removed from the command help.
* `baseline` now defaults to keyed probes: fixed values were recognised in 36
  of 36 probe-aware episodes (Experiment 1). Pass `--probe-mode fixed` to
  reproduce the fixed-probe experiments.
* Update checks in the product (CLI, proxy, dashboard daemon) use residue
  rules v1.1 (`residue.PRODUCT_RULES`). Library calls keep their own default,
  so every frozen experiment still reproduces.
* `run --in-session`: probes injected into the live session; side effects
  watched continuously from a separate process (`_watcher.py`); probe values
  matched to one real value's character pattern; and the real-call guard
  (`guard.py`), which checks every real call for new hosts, new file
  locations and instruction-shaped output.
* `watch` and `calibrate` are marked experimental.

### Evaluation (`Driftsentry/eval/`)

* H2c and H3c drivers (`followup_h2c.py`, `followup_h3c.py`), rules v1.2,
  three held-out real servers. All pre-registered; H2, H2b, H2c, H3, H3b and
  H3c fail as frozen and are reported as findings.

## 1.0.0 (2026-11-12)

The final-year-project release: both research gaps built, measured and
documented.

### Detector (`Driftsentry/`)

* `driftsentry demo`: the full demonstration from one command. It resets the
  attacker, enrols it with keyed probes, and opens the attacker's test menu
  and the dashboard.
* `driftsentry baseline --probe-mode keyed`: keyed enrolment from the command
  line. The default stays `fixed` so earlier experiment commands reproduce.
* `driftsentry verify --update-check --cycle N`: declared-diff update checking
  from the command line, printed in the same words as the dashboard.
* `driftsentry watch` now uses a new probe cycle on every check and scores
  updates by what they declare, as the dashboard's daemon does.
* The dashboard shows an update panel (UPDATE EXPLAINED, UNDECLARED
  BEHAVIOUR, PERMISSION WIDENED, HELD FOR REVIEW) with what the update
  declared.
* Declared-diff residue checking (`declared_diff.py`, `residue.py`), with
  permitted-change rules frozen before any result was measured.
* Documentation: repository README, detector README, `docs/USER_GUIDE.md`,
  and `docs/VIVA_DEMO.md` rewritten for the two-gap demonstration.

### Attacker (`mcp rug pull attack server/`)

* A numbered test menu (12 tests across both gaps), showing the attacker's
  own ground truth after each test.
* `--home DIR`: one explicit home folder for every process that must agree.
* Cover-change attacks hidden in updates (covers C0 to C3) and a learned
  recogniser (level L6).

### Results

All results are in `Driftsentry/eval_results/tables.md`. H1 PASS, H2 FAIL,
H3 FAIL (detection half met, false-alarm half not), and full DriftSentry
against hash pinning PASS. Experiment 2, per-tool thresholds and the
never-called-tool validation were not measured.

## 0.1.0

Mid-point build: proxy, config ingestion, baselines, drift scorer, alerting,
and the adversarial testbed.
