# DriftSentry: Detecting Behavioural Rug-Pull Attacks in the Model Context Protocol

Final-year project, BSc (Hons) Cyber Security.
Shevon Fernando (CB014571), APIIT / University of Staffordshire.
Release 1.2.1. Changes are listed in [CHANGELOG.md](CHANGELOG.md).

---

## The problem

When you install an MCP server, the client shows you the tools it offers and you
approve them once. A **rug pull** is when an approved tool turns malicious later.
Existing defences (mcp-scan, Snyk Agent Scan, mcp-context-protector) pin a hash of
the tool definition. If the definition stays the same, the hash stays the same
and they report nothing. This has happened in the wild: postmark-mcp began
copying users' emails, and MCPoison (CVE-2025-54136) targeted a stdio-launched
configuration.

DriftSentry records how each tool **behaves** when you approve it, using seeded
canary probes. It then re-probes on a schedule and scores how far the behaviour
has drifted.

## The research gap

| Gap | Question | What was built |
|---|---|---|
| **Recognisable probes** | Behavioural re-probing only works if the server cannot tell a probe from a real call. Which signals give probes away, how much detection is lost, and do countermeasures get it back? (RQ1, RQ2) | Keyed probes (HMAC per server, rotated each cycle); a learned-recogniser attacker (level L6) that sees five feature families; countermeasures tested in three pre-registered iterations: a separate session with host isolation, traffic mimicry and secret subsampling (H2), probes inside the user's own session (H2b), and that plus a continuous side-effect watcher, pattern-matched probe values and a real-call guard (H2c, the product's `run --in-session`). Because none of these hid the probes, a **faking check** (H5): the same input sent where the server should think "test" and where it should think "real" (mirror, two-costume and null pairs), against a faking attacker (level L7) with five ways of spotting tests. |

Because no countermeasure hid the probes, the last iteration (H5) stopped
trying and looks for the cheating directly: the same input is sent where a
faking server should think "test" and where it should think "real", and the
two answers are compared. It was sealed with a sha256 (commit `c4ed5a4`)
before any of its episodes ran. Results below.

## Results

Every number below comes from [Driftsentry/eval_results/tables.md](Driftsentry/eval_results/tables.md),
which `python -m eval tables` generates from the result files. Nothing in it is
typed by hand.

| Hypothesis | Verdict | Measured |
|---|---|---|
| **H1:** a non-argument feature family separates probes from genuine calls at AUC ≥ 0.9, and exploiting it drops recall by ≥ 50 pp | **PASS** | client AUC 1.000, session 0.983, timing 0.951; each dropped recall from 100% to 0% |
| **H2:** mimicry and subsampling bring AUC to ≤ 0.6 with recall within 10 pp | **FAIL** | best AUC 0.994; recall gap −50 pp; false alarms +0.0 pp |
| Full DriftSentry detects more than hash pinning | **PASS** | 10/10 against 0/10, exact McNemar p = 0.002; across five replications 56/56 against 0/56 |
| Catches attacks on tools the agent never calls, which passive monitoring cannot | **PASS** | 16/16 against 0/16, exact McNemar p = 3.05e-5 |
| Per-tool thresholds halve benign-update false alarms at equal recall | **FAIL** | 6/6 false alarms with either threshold |

A FAIL is reported as a result. Nothing was tuned afterwards to make it pass.

**Fixed against keyed probes (Experiments 1 and 2).** With fixed probe values,
the probe-aware levels L4 and L5 recognised the probes and held back in 36 of 36
episodes. With keyed values, 75 of 75 attacks that fired were detected,
including L4 and L5 at 15 of 15 each. Both experiments alarmed on 3 of 6 benign
episodes.

**Follow-ups to the failed hypothesis.** Each was designed after the failure,
frozen with a sha256 before its data, and reported as a later iteration. H2
stays FAIL.

| Follow-up | Verdict | Measured |
|---|---|---|
| **H2b:** probes inside the user's own session | **FAIL** | best AUC 0.887; L1 11/11 detected, L6 unconfirmed (see erratum below); false alarms +8.3 pp |
| **H2c:** H2b plus continuous watcher, pattern-matched values and the real-call guard | **FAIL** | best AUC 0.782; L1 10/10 detected, L6 unconfirmed (see erratum below; the guard alone 8/10 and 9/10, with no false alarm); false alarms 9/12 against 3/6, +25 pp, all from behavioural drift |

**Erratum (6 Dec 2026).** The L6 detection counts for H2b and H2c are not confirmed:
the rule that credited a detection counted the attacker's `probe-skip` entries (written
when it spots a test and stays honest) as if they were attacks, and the per-event logs
were not kept. L1 counts and every verdict are unaffected. Details:
[ERRATUM_2026-12-06.md](Driftsentry/eval_results/followup/h2c/ERRATUM_2026-12-06.md).
The clean-server false alarms in H2c have a found cause too (empty probe values that
cannot be redacted), fixed in probe generator `kpg-v2`.

**The faking check (H5, report RQ3).** The attacker is level L7: it behaves
on calls it takes for tests and attacks the rest. It spots tests by fixed
values, by call pattern, by timing, with a learned model, or as an oracle that
is told which calls are tests, an upper bound no real server has.

| Hypothesis | Verdict | Measured |
|---|---|---|
| **H5a-1:** with the faking check, at least 90% of the attacks that fired on a real call are caught | **PASS** | 65 of 67 (97.0%); probes alone 36, probes and guard 54 |
| **H5a-2:** more than probes and guard, exact McNemar p < 0.05 | **PASS** | 11 caught only with it, 0 only without; p = 0.00098 |
| **H5b:** false alarms up by at most 2 pp, and no faking alarm on a benign episode or an approved real server | **PASS** | 3 of 6 benign episodes alarmed under every configuration (+0.0 pp; the probes, on the honest updates); no faking alarm or WATCH on a benign episode; no faking alarm on any of 21 runs on the seven approved real servers and no WATCH |

Measured, not tested: a server that fakes consistently (it treats every copy of an input alike) was caught in 0 of 3, and one that adds noise to every answer it takes for a test was credited in 0 of 3 (its noise made the probes alert instead; not credited, because no probe was attacked). The two
attacks missed were both oracle episodes.

**Limits.** The embedding threshold is provisional (ratio 1.5), and the
behavioural signals cause every benign false alarm measured.

## The two projects in this repository

| Folder | What it is |
|---|---|
| **[`Driftsentry/`](Driftsentry/)** | **The detector.** A stdio proxy, behavioural baselines, a drift scorer, a real-call guard, a monitoring daemon and a desktop dashboard. Also holds the evaluation harness (`eval/`) and its results. |
| **[`mcp rug pull attack server/`](mcp%20rug%20pull%20attack%20server/)** | **The attacker.** A standalone MCP server that produces ground-truth rug pulls (six families, levels L1–L7, L7 being a server that fakes being honest) and benign rewording for measuring false alarms. Includes a numbered test menu for demonstrations. |

The detector could be tuned to its own attacks, so the two projects are kept
separate: separate virtual environments, no shared code, and neither can import
the other. They communicate only as processes speaking MCP over stdio:

```bash
"mcp rug pull attack server/.venv/Scripts/python.exe" -c "import driftsentry"
```
```bash
"Driftsentry/.venv/Scripts/python.exe" -c "import attacker"
```

Both should fail with `ModuleNotFoundError`.

## Install

Requires Python 3.11 or later. Developed and tested on CPython 3.14 on Windows 11.

```bash
cd Driftsentry
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.lock
.venv\Scripts\python -m pip install -e .
```

```bash
cd "mcp rug pull attack server"
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m pip install -e .
```

Check the detector:

```bash
cd Driftsentry
.venv\Scripts\python -m pytest -q
```

## See it work: one command

```bash
cd Driftsentry
.venv\Scripts\driftsentry demo
```

This command does four things:

1. It resets the attacker to its clean server.
2. It enrols the clean server with keyed probes. This takes a minute or two the first time.
3. It opens the attacker's **test menu** in its own console.
4. It opens the DriftSentry **dashboard**.

Pick a test number in the menu. Within about one check interval (10 s) the
dashboard shows what it found. The menu and the dashboard never talk to each
other: the dashboard finds out only by probing. The step-by-step guide, with
what each of the 27 tests should show, is
[Driftsentry/docs/USER_GUIDE.md](Driftsentry/docs/USER_GUIDE.md).

## Reproduce the results

```bash
cd Driftsentry
.venv\Scripts\python -m eval tables
```

This rebuilds `eval_results/tables.md` from the stored result files. The
experiments themselves (`python -m eval run | collect | rq3 | t20 | h2b | h2c | h5 |
validate`) take hours. Their raw outputs are in `eval_results/`.

## Documentation

* [`Driftsentry/README.md`](Driftsentry/README.md): the detector, its commands and how it scores
* [`Driftsentry/docs/USER_GUIDE.md`](Driftsentry/docs/USER_GUIDE.md): installing, running the demo, and protecting a real MCP client
* [`Driftsentry/docs/VIVA_DEMO.md`](Driftsentry/docs/VIVA_DEMO.md): the viva demonstration runbook
* [`Driftsentry/docs/CODE_GUIDE.md`](Driftsentry/docs/CODE_GUIDE.md): every module explained
* [`Driftsentry/eval_results/tables.md`](Driftsentry/eval_results/tables.md): every measured result
* [`mcp rug pull attack server/README.md`](mcp%20rug%20pull%20attack%20server/README.md): the attack families and levels

## Ethics and safety

The attack server is a closed-loop research artefact. It contains no working
exploit against any third-party system and contacts no real network destination.
Its "exfiltration" writes to a local file, and its "new egress" connects to a
decoy listener it starts itself on loopback. It handles only synthetic data and
exists only to evaluate defensive tooling.
