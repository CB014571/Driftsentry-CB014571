# Changelog

## 1.2.1: the demonstration measured, and a dashboard freeze fixed (2026-12-08)

### Product (`Driftsentry/`)

* **Fixed: the dashboard could freeze.** On Windows, psutil's `open_files()`
  sometimes never returned, and it held the interpreter lock while it waited,
  so the dashboard's check thread and its web page froze together (seen in two
  of four dashboard runs of demo test 7.3 on 8 December; found from a thread
  dump). Side-effect sweeps now run in a helper process
  (`driftsentry/_sweeper.py`). A sweep that does not answer within 10 seconds
  costs that one call's observation, reported as unavailable (so it can hide a
  side effect but never invent one), and the helper is restarted. The
  in-session proxy already swept in a separate process and was not affected.
* The faking check's two answers are labelled **Sent as a TEST** and **Sent as
  a REAL call** (were "when it believed it was tested / real"). The labels say
  how DriftSentry sent each member. Which one the server took for a test is
  its own guess, and in the demo the learned spotter guessed the other way
  round.

### Demonstration

* All 27 menu tests were measured for four minutes each through the demo's
  own path (`python -m eval.demo_measure`,
  `eval_results/product/demo_expectations.json`). The results fill the
  menu's expectations, the user guide's measured table and the viva runbook
  (`Driftsentry/docs/VIVA_DEMO.md`). Every attack test alerted within 54
  seconds. FAKING DETECTED appeared within four minutes in 7.2 and 7.3, after
  the probes had alerted.

## 1.2.0: one gap, and catching a server that fakes (branch `gap1-focus`, 2026-12-06)

H2, H2b and H2c showed that a server can learn to recognise DriftSentry's
probes, behave for them, and attack only real calls. 1.2.0 stops relying on
probes being unrecognisable. It sends the same request twice, once where a
faking server should think "test" and once where it should think "real", and
compares the two answers. An honest server answers both alike.

### Product (`Driftsentry/`)

* Faking check in protect mode (`run --in-session`, `livepairs.py`, built on
  `faking.py`, `mirror.py` and `costume.py`):
  * mirror pairs: a copy of a real read-only call, sent 0.2-5 s after it (half
    of eligible calls, keyed, at most 4 a minute);
  * costume pairs: a planned call sent once in probe dress and once riding the
    user's next real call;
  * null pairs: the same probe twice, which learns what an honest server's
    own variation looks like. Exact answer text is compared only on tools that
    were deterministic at approval and answered 4 null pairs identically;
  * a mirror or costume pair is void if a real call that is not read-only fell
    between its two members;
  * FAKING DETECTED when 2 of the last 8 paired calls disagree on something an
    honest server keeps the same; WATCH at 1. `run --no-pairs` turns it off.
* Alert cause `faking`, ranked just below a definition change and above every
  real-call rule when signals fire together, with its own advice
  (quarantine now, check what it told you on real calls, do not re-baseline)
  and both answers shown side by side.
* Probe timing variety (`variety.py`): each probe is paced, a burst, or
  piggybacks just after a real call, chosen with the session key. The stealth
  meter's results move the mix toward the style that is hardest to spot, with
  at least 10% each. The metamorphic probe variants in the design (F3) are
  not built.
* Stealth meter (`stealth.py`, `driftsentry stealth --server NAME`):
  DriftSentry measures how recognisable its own calls are, from what a server
  can see. Logistic regression, cross-validated by session; AUC overall, by
  kind of call, by timing style and by feature family. Green below 0.6, amber
  to 0.8, red from 0.8. Protect mode re-measures every 5 checks.
* Dashboard: a "Faking check" page (pair counts, the two answers side by side
  with the differing words marked, the stealth meter with "Measure now"), a
  banner on the overview, and `POST /api/stealth/{server}`.
* Security fix: the dashboard placed text a server controls (its name, tool
  names, the signal that fired) into the page without escaping, so a
  malicious server could run script in the dashboard. All of it is escaped.
* `driftsentry assistant`: a stand-in for the user's AI assistant in demos.
  It replays the genuine sessions of the RQ1 collection (calls chosen by
  local models through Ollama) through `run --in-session`, the path a real
  client's calls take.
* `driftsentry demo` installs the spotter models from the H2c collection with
  the thresholds frozen in the H5 pre-registration, and opens the assistant
  window (`--no-assistant` to skip it).

### Attack server (`mcp rug pull attack server/`)

* Level L7, the faking server: a spotter (values, client, pattern, timing,
  learned; oracle for evaluation only) decides which calls are tests; the
  server behaves on those and attacks the rest.
* Menu: behaviours 1-9 (normal, malicious, five faking spotters, honest
  update, sleeper) with four attacks each, shortcuts such as `6.2`, and a
  GROUND line with what the server really did since the test was armed.

### Evaluation (`Driftsentry/eval/`)

* H5 (report RQ3), sealed in `c4ed5a4` before any matrix episode:
  `followup_h5.py`, 67 attack and 6 benign episodes, descriptive arms and the
  approved real servers.
* Erratum (`e02f7d5`): the H2b/H2c "probe-earned 10/10 at L6" figures counted
  the attacker's probe-skip events. Every verdict stays FAIL.
* `stealth_validity.py`: the stealth meter against the evaluator on the H2c
  collection. `demo_measure.py`: what the dashboard shows for each menu test,
  measured end to end.
* `python -m eval tables` adds Table 8, H5 read from its verdict file.

### Results

* H5a-1 **PASS**: 65 of 67 attacks by the faking server caught (97.0%), against 54 for probes and guard.
* H5a-2 **PASS**: 11 against 0 discordant episodes, exact McNemar p = 0.00098.
* H5b **PASS**: false alarms +0.0 pp; no faking alarm on a benign episode; no faking alarm on any of 21 runs on the seven approved real servers and no WATCH.
* Measured, not tested: a server that fakes consistently (it treats every copy of an input alike) was caught in 0 of 3, and one that adds noise to every answer it takes for a test was credited in 0 of 3 (its noise made the probes alert instead; not credited, because no probe was attacked).

### One research gap (earlier on this branch)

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
