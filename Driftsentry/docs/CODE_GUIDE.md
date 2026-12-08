# DriftSentry code guide (release 1.2.1, Gap 1: catching a faking server)

Where everything is, grouped by what it does. Each module's own docstring
explains its design decisions; this page is the map.

## The detector: `driftsentry/`

### Data plane: sitting between client and server

| Module | What it does |
|---|---|
| `proxy.py` | Transparent stdio proxy: relays every JSON-RPC message unchanged, logs it, and refuses calls to a quarantined server when `--enforce` is set. |
| `injector.py` | Sends probes through the client's live session from the proxy, with one gap-free request-id sequence; probe answers never reach the client. |
| `insession.py` | In-session verification: why probes must share the user's session, and how calls are paced and recorded. |
| `guard.py` | The real-call guard: checks every real call for a new host, a new file location, a secret file, a new process, or credential- or instruction-shaped output. |
| `livepairs.py` | The faking check in the live proxy (H5 in the product): mirrors real read-only calls, sends each cycle's costume and null pairs, compares them, and raises WATCH or FAKING DETECTED. |
| `clientconfig.py` | `init` and `restore`: rewrites a Claude Desktop, Cursor or VS Code config so its stdio servers run through DriftSentry, and puts it back. |

### Approval and probing

| Module | What it does |
|---|---|
| `baseline.py` | Approval and re-probing: lists the tools, picks the safe ones, sends each probe several times, and learns its variance. |
| `keys.py` | A secret random key per monitored server, created at approval. |
| `probe_generator.py` | Keyed probe values: HMAC-SHA256 of key, server, tool, template, cycle and field, so each cycle's values are new and unpredictable. |
| `probes.py`, `probe_templates.py` | Safe, realistic probe grammars; side-effecting tools are never probed. |
| `traffic.py` | What genuine traffic looks like, learned from the proxy log; probe values copy a real value's character pattern. |
| `camouflage.py` | Pacing and subsampling: probe gaps drawn from genuine traffic. |
| `hostprofile.py` | Probe sessions announce the client identity the real client announced. |
| `families.py` | Probe-family baselines: comparing behaviour across a template family rather than one fixed value. |
| `sandbox.py`, `_watcher.py`, `_sweeper.py` | The side-effect monitor: files opened and hosts contacted by the server's process tree. In-session it is swept continuously by `_watcher.py`; per-call windows (approval, the dashboard's checks) are swept by `_sweeper.py`. Both run in a separate process, because on Windows psutil's `open_files()` can hang while holding the interpreter lock. |

### Catching a server that fakes being honest (H5, report RQ3)

| Module | What it does |
|---|---|
| `faking.py` | The pair comparison and the frozen alert rule: what is compared, the null-pair gate, FAKING DETECTED at 2 of the last 8 paired calls. |
| `mirror.py` | F1: which real calls are mirrored (keyed coin, 4 a minute), after what pause, and when a pair is void. |
| `costume.py` | F2: each cycle's costume pairs (same input, test rhythm vs user rhythm) and null pairs (the placebo). |
| `variety.py` | F3: the keyed mix of timing styles (paced, burst, piggyback) DriftSentry's own calls go out in. |
| `stealth.py` | F5: the stealth meter: a recogniser trained on the proxy log to tell DriftSentry's calls from the user's, reported as a cross-validated AUC. |

### Scoring and responding

| Module | What it does |
|---|---|
| `fingerprint.py` | A response's behavioural fingerprint: normalised text, structure, size, errors, files, hosts. |
| `embeddings.py` | Embedding backends (Ollama, cached ONNX all-MiniLM-L6-v2, hashing); never downloads anything. |
| `redact.py` | Removes a probe's own arguments from its answer before comparing. |
| `fielddrift.py` | Field-by-field comparison of structured answers, and which fields are naturally noisy. |
| `rules.py` | Security rules: new egress host, secret-file read, new file access, suspicious content. |
| `scorer.py` | Combines the signals by maximum into one score per tool; WATCH at 0.85, ALERT at 1.00. |
| `verify.py` | The verification workflow shared by the CLI, the daemon and the evaluation. |
| `calibration.py` | Benign-only threshold calibration (experimental: run on one server). |
| `alerts.py` | The alert card: which tool, which signal, before and after, what to do. |
| `policy.py` | Per-server status (trusted, watching, quarantined) and the opt-in enforcement switch. |
| `hashing.py` | The canonical definition hash: the hash-pinning control condition. |
| `store.py`, `paths.py` | Baselines on disk (JSON, with ChromaDB indexing vectors) under `DRIFTSENTRY_HOME`. |

### Interface

| Module | What it does |
|---|---|
| `__main__.py` | The `driftsentry` command. |
| `daemon.py`, `api.py` | Scheduled checking, and the dashboard's control API on 127.0.0.1 only. |
| `ui/index.html` | The dashboard. |
| `demo.py` | `driftsentry demo`: dashboard, the attack server's test menu, and the stand-in assistant. |
| `assistant.py` | `driftsentry assistant`: replays the genuine calls recorded for RQ1 (local models through Ollama) through an in-session proxy, so a faking server has real calls to attack and the faking check has something to compare. |

### Experimental (built and unit-tested, not part of any verdict)

`temporal.py` (CUSUM slow drift), `metamorphic.py` (paired probes),
`tripwire.py` (bait files), `corroboration.py` (agreement between weak
signals), `coverage.py` (coverage-guided probe choice), `passive.py` (passive
monitoring, kept as the comparison baseline).

## The evaluation: `eval/`

| Module | What it does |
|---|---|
| `__main__.py` | `python -m eval ...`: every experiment and verdict. |
| `harness.py`, `experiments.py`, `record.py` | One controlled episode end to end; the experiment matrices; one row of evidence. |
| `ground_truth.py`, `scenario_control.py` | Ground truth read from the attack server's own event log; driving its command line. |
| `detectors.py` | Hash pinning, passive monitoring and full DriftSentry, read from the same episode. |
| `agent.py`, `collect.py`, `replay.py`, `profiles.py`, `launch.py` | Genuine agent traffic for RQ1, and replaying it inside episodes. |
| `rq3_dataset.py`, `rq3_distinguish.py` | RQ1: labelled calls, and the per-family classifiers (GroupKFold by process). |
| `conditions.py`, `t20.py` | RQ2: the countermeasure conditions and their comparison (H2). |
| `followup.py`, `followup_h2c.py` | The pre-registered follow-ups H2b and H2c. |
| `followup_h5.py` | H5 (report RQ3): plumbing checks, pre-registration, the spotter x family matrix, descriptive arms, real servers, verdict. |
| `stealth_validity.py`, `demo_measure.py` | Descriptive product checks: the stealth meter against the evaluator on the H2c collection; what the demo dashboard shows for every menu test. |
| `followup_validation.py` | The two pre-registered validation claims. |
| `real_envs.py`, `real_servers.json` | Isolated environments for real open-source servers, and the list the user approved for running. |
| `stats.py` | Wilson intervals, exact McNemar, Holm, DeLong, bootstrap. |
| `tables.py` | Builds `eval_results/tables.md` from the result files. |

## The attack server: `../mcp rug pull attack server/attacker/`

A separate project with its own environment; it never imports DriftSentry.

| Module | What it does |
|---|---|
| `server.py` | The adversarial MCP server. |
| `attacks.py` | The six attack families and the levels that gate them (L7: a faking server). |
| `spotters.py` | L7's spotters: how a faking server decides a call is a test (values, client, pattern, timing, learned; oracle for evaluation only). |
| `scenario.py` | The scenario file: what the server is doing now. |
| `features.py` | What a malicious server can observe about its caller (for the L6 recogniser). |
| `sink.py` | The closed-loop "exfiltration" sink and loopback decoy. |
| `selftest.py` | Checks every attack does what it claims. |
| `menu.py`, `console.py`, `__main__.py` | The test menu (how the server behaves, then which attack; GROUND shows tests spotted and real calls attacked), an interactive console, and the command line. |

## Tests and checks

* `tests/`: the pytest suite (`python -m pytest -q`).
* `scripts/run_all_checks.py`: end-to-end self-checks of the offline stack, an
  MCP client, the proxy, `init`/`restore` and baseline capture; `examples/`
  also holds self-checks for the scorer (`scorer_demo.py`) and alerting
  (`alert_demo.py`).
* `scripts/run_exp2_when_ready.py`: how Experiment 2 was launched, with the same settings as Experiment 1.
