# DriftSentry

**Detects behavioural rug-pull attacks in the Model Context Protocol (MCP).**

Release 1.2.0. This is the detector half of the final-year project. The project
overview, the research gap and the headline results are in the
[repository README](../README.md). Every measured number is in
[eval_results/tables.md](eval_results/tables.md).

---

## What it does

1. **Baseline at approval.** When you approve a server, DriftSentry sends each
   safe tool a set of canary probes and records how it answers: response
   embeddings and their natural variance, structure, files opened, and network
   hosts contacted. Tools that look side-effecting (`send_email`,
   `delete_file`) are never probed. They are monitored by observation.
2. **Re-probe on a schedule.** It probes again later and scores the drift
   against the baseline. With **keyed probes** the values are drawn from a
   secret per-server key and change every cycle, so a server cannot learn to
   recognise them by their values and behave only while it is being tested.
3. **Check the real calls too.** In protect mode (`run --in-session`) the
   probes travel inside the user's own session, and the real-call guard checks
   every genuine call for new hosts, new files and instruction- or
   credential-shaped output, so a server that behaves for probes and attacks
   the user is still caught.
4. **Catch a server that fakes.** A server can learn to tell DriftSentry's
   calls from the user's (H1), and hiding them did not succeed (H2, H2b, H2c).
   So DriftSentry also sends the same input where the server should think
   "test" and where it should think "real", and compares the two answers:
   a **mirror** repeats a user's own read-only call a moment later, a
   **two-costume** pair sends one input in the test rhythm and in the user's
   rhythm, and **null** pairs measure how much each tool varies on its own.
   Two disagreeing pairs out of the last eight raise **FAKING DETECTED**.
   A **stealth meter** shows how recognisable DriftSentry's own calls are,
   and steers the mix of timing styles they are sent in.
5. **Explain and contain.** An alert names the tool, the signal, a before and
   after, and mitigations specific to the cause. The server is marked
   quarantined. With `--enforce` the proxy refuses calls to it.

No language model sits in the decision path. Scoring is deterministic, so a
score can be reproduced from a stored baseline.

## Install

Python 3.11 or later. Developed and tested on CPython 3.14 on Windows 11.

```bash
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.lock
.venv\Scripts\python -m pip install -e .
```

`requirements.lock` holds the exact versions used for the results.
`requirements-optional.txt` lists optional semantic-embedding backends.

```bash
.venv\Scripts\python -m pytest -q
```

## The product: one workflow

| Step | Command | What it does |
|---|---|---|
| 1. Approve | `driftsentry baseline --server NAME --exec CMD...` | Record the server's behaviour with keyed probes (the default since 1.1.0). |
| 2. Protect | `driftsentry run --server NAME --in-session --exec CMD...` | Proxy the server and verify it from inside the live session: probes travel with the user's own calls, and every real call is checked by the real-call guard. Alerts quarantine the server; `--enforce` also refuses calls to it. |
| 3. Re-check | `driftsentry verify --server NAME` | Check the server once against its baseline, outside a session. |
| Respond | `driftsentry report`, `quarantine`, `trust` | Alert history and policy state. |
| Set up | `driftsentry init --config PATH`, `restore` | Route an MCP client's servers through DriftSentry in protect mode (`run --in-session`), and take it out again. |

### What is measured, and what is not

| Part | Status | Evidence |
|---|---|---|
| Keyed probes | Core | Probe-aware attacks fired and were detected 30 of 30 times; fixed probes were recognised in 36 of 36 episodes (Experiments 1 and 2). |
| Side-effect and content rules | Core | Caught exfiltration and new egress with no false alarm (ablation, Experiment 2). |
| Real-call guard | Core | Caught probe-aware attacks on real calls; raised no false alarm in H2c. |
| Faking check (mirror, two-costume and null pairs) | Core | H5, sealed before any episode: with it, 65 of 67 attacks by a faking server were caught, against 54 of 67 for probes and guard (exact McNemar p = 0.00098); no faking alarm on any of 6 benign episodes. No faking alarm on any of 21 runs on the seven approved real servers and no WATCH. H5a-1 PASS, H5a-2 PASS, H5b PASS; `eval_results/tables.md`, Table 8. |
| Stealth meter, probe variety | Descriptive | The meter's AUC on the H2c collection was 0.867 against the evaluator's 0.782 [0.753, 0.810]: it reads high, so it errs towards warning. It steers timing only. Not part of any verdict. |
| Behavioural drift (embedding, determinism) | Core, uncalibrated | The only signal that catches silent tampering, and the source of every benign false alarm measured. Calibrate it per server before relying on its alerts. |
| `driftsentry demo`, `ui` | Demonstration | The attacker's test menu and the dashboard. See [docs/USER_GUIDE.md](docs/USER_GUIDE.md). |
| `watch` | Experimental | Verifies from a separate session, which a probe-aware server can recognise (H1). Prefer `run --in-session`. |
| `calibrate` | Experimental | Works, but has only been run on one server. |
| CUSUM, metamorphic relations, tripwires | Experimental | Built and unit-tested; not part of any verdict. Metamorphic input variants for the faking check were designed but not built. |

Other options: `verify --hash-only` is the mcp-scan-style control; `baseline --probe-mode fixed` reproduces the fixed-probe experiments.

Data is stored under `.driftsentry_data/`, or `DRIFTSENTRY_HOME` if set:
baselines, the calibration, alerts (JSONL), policy and the per-server probe keys.

## How a score is made

| Signal | Catches | Weight |
|---|---|---|
| Definition hash change | A rug pull that edits name, description or input schema | hard trigger (3.0) |
| Embedding distance against the tool's own variance band | Response content shifting while the definition is unchanged | calibrated (1.0 = alert) |
| Structural change | Changed response shape | 0.85 (WATCH on its own, never ALERT) |
| Determinism break | A tool that answered a probe identically now varies | 1.15 |
| Field drift | A specific output field changed value | 1.6 |
| Security rules: new egress host, new file opened, credential- or instruction-shaped output | Exfiltration, new egress, content injection | 2.0 high, 1.1 medium |
| Faking: two answers to one input disagree where the tool's null pairs agree | A server that behaves only when it believes it is tested | 2.2 at two of the last eight pairs; one pair is WATCH (0.9) |

WATCH starts at 0.85 and ALERT at 1.00.

Signals are combined by **maximum**, not by sum. The embedding and structural
signals read the same response and are correlated, so summing would let benign
noise add up to an alert.

**Calibration** sets the threshold at a quantile of the benign drift
distribution (default: 99th percentile × 1.25). It records how much evidence
produced the threshold and warns when that evidence is thin. It never drops
below 1.0.

**Embedding backends.** `--embedding auto` uses the best backend already
installed and never downloads anything: Ollama if running, then a cached ONNX
all-MiniLM-L6-v2, then a dependency-free hashing backend, which measures only
lexical change and warns that it does. Baselines record their backend, and
baselines from different backends are never compared.

## The evaluation

`eval/` is the harness. It launches the attack server as a separate process,
reads ground truth from the attacker's event log, and writes CSV/JSONL to
`eval_results/`.

```bash
.venv\Scripts\python -m eval tables
```

This rebuilds `eval_results/tables.md` from those files. The experiment
subcommands are `run`, `collect`, `rq3`, `t20`, `h2b`, `h2c`, `h5` and `validate`.
Full sweeps take hours.

## Repository layout

```
driftsentry/        the detector
  proxy.py            stdio proxy (data plane)
  baseline.py         probing, variance learning, re-probing
  probe_generator.py  keyed probe values (HMAC per server, per cycle)
  scorer.py           signals, combination, verdict
  guard.py            the real-call guard
  faking.py           the faking check's comparison and alert rule
  mirror.py costume.py  mirror pairs; two-costume and null pairs
  livepairs.py        the faking check inside the live proxy
  variety.py stealth.py  timing styles; the stealth meter
  calibration.py      benign-only threshold
  alerts.py policy.py the alert card, quarantine, enforcement
  daemon.py api.py    scheduled checking and the localhost API (127.0.0.1)
  ui/index.html       the dashboard
  demo.py             `driftsentry demo`
eval/               the evaluation harness and statistics
eval_results/       raw results and tables.md
tests/              pytest suite
examples/ scripts/  per-component self-checks (scripts/run_all_checks.py)
docs/               user guide, viva runbook, code guide (earlier working
                    documents are kept in docs/archive/)
```

## Limits

* Only stdio servers are proxied. HTTP entries in a client config are reported
  and left alone.
* A tool that is never probed (side-effecting) is covered only by observation
  of real calls.
* Keyed probes defeat a recogniser that keys on probe **values**. RQ1 measured
  that client, session and timing features still give probes away, and the
  countermeasures tested did not close that (H2 failed).
* The faking check misses a server that fakes consistently (caught in 0 of 3 in H5) and cannot compare exact text on a tool whose answers vary, so a server that adds noise to every test answer is left to the probes (credited in 0 of 3).
