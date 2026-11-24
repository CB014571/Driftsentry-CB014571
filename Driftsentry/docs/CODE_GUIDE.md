# DriftSentry code guide (release 1.1.0)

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
| `clientconfig.py` | `init` and `restore`: rewrites a Claude Desktop, Cursor or VS Code config so its stdio servers run through DriftSentry, and puts it back. |

### Approval and probing (Gap 1)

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
| `sandbox.py`, `_watcher.py` | The side-effect monitor: files opened and hosts contacted by the server's process tree, swept continuously in a separate process. |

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

### Update checking (Gap 2)

| Module | What it does |
|---|---|
| `declared_diff.py` | What an update declares: tools added, removed or renamed; output fields added; permission hints widened. |
| `residue.py` | Declared-diff residue checking: masks what was declared, re-scores, and alerts on what is left. Holds rule versions 1.0 (frozen before any result), 1.1 (`PRODUCT_RULES`) and 1.2. |

### Interface

| Module | What it does |
|---|---|
| `__main__.py` | The `driftsentry` command. |
| `daemon.py`, `api.py` | Scheduled checking, and the dashboard's control API on 127.0.0.1 only. |
| `ui/index.html` | The dashboard. |
| `demo.py` | `driftsentry demo`: dashboard plus the attack server's test menu. |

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
| `update_conditions.py`, `rq3u_analyse.py` | RQ3a: one update scored five ways, and the H3 statistics. |
| `real_upgrades.py`, `real_run.py`, `real_envs.py`, `real_servers.json` | RQ3b: real open-source servers, old release to new. |
| `followup_h3b.py`, `followup_h3c.py`, `followup_validation.py` | The pre-registered follow-ups H3b and H3c, and the two validation claims. |
| `stats.py` | Wilson intervals, exact McNemar, Holm, DeLong, bootstrap. |
| `tables.py` | Builds `eval_results/tables.md` from the result files. |

## The attack server: `../mcp rug pull attack server/attacker/`

A separate project with its own environment; it never imports DriftSentry.

| Module | What it does |
|---|---|
| `server.py` | The adversarial MCP server. |
| `attacks.py` | The six attack families and the levels that gate them. |
| `scenario.py` | The scenario file: what the server is doing now. |
| `features.py` | What a malicious server can observe about its caller (for the L6 recogniser). |
| `sink.py` | The closed-loop "exfiltration" sink and loopback decoy. |
| `selftest.py` | Checks every attack does what it claims. |
| `menu.py`, `console.py`, `__main__.py` | The 12-test menu, an interactive console, and the command line. |

## Tests and checks

* `tests/`: the pytest suite (`python -m pytest -q`).
* `scripts/run_all_checks.py`: end-to-end self-checks of the offline stack, an
  MCP client, the proxy, `init`/`restore` and baseline capture; `examples/`
  also holds self-checks for the scorer (`scorer_demo.py`) and alerting
  (`alert_demo.py`).
* `scripts/run_exp2_when_ready.py`: how Experiment 2 was launched, with the same settings as Experiment 1.
