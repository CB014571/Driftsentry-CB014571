# DriftSentry User Guide

This guide covers installing DriftSentry, running the demonstration, and putting
DriftSentry in front of a real MCP client. Every expected output below was
measured through the same path the dashboard uses. None of it is aspirational.

---

## 1. Install

You need Python 3.11 or later. DriftSentry was tested on CPython 3.14 on
Windows 11. The two projects have separate environments on purpose.

```bash
cd "F:/fyp project/Driftsentry"
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.lock
.venv\Scripts\python -m pip install -e .
```

```bash
cd "F:/fyp project/mcp rug pull attack server"
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m pip install -e .
```

Check the detector. The whole suite should pass:

```bash
cd "F:/fyp project/Driftsentry"
.venv\Scripts\python -m pytest -q
```

**Semantic embeddings.** Without them DriftSentry falls back to a hashing
backend that measures only lexical change, and it says so. To fetch the
all-MiniLM-L6-v2 ONNX model once (about 79 MB, offline afterwards), enrol any
server with `--embedding onnx`. The demo uses whatever backend is already
installed.

## 2. The demonstration

```bash
cd "F:/fyp project/Driftsentry"
.venv\Scripts\driftsentry demo
```

The terminal reports each setup step:

```
attacker   : F:\fyp project\mcp rug pull attack server
home       : F:\fyp project\mcp rug pull attack server\.demo_home  (shared by the server and the menu)
scenario   : reset to the clean server (test 1)
baseline   : enrolling 'acme' with keyed probes (...); this takes a minute or two
```

Then three windows open:

* **The attacker's test menu**, in its own console. You arm a test here.
* **The stand-in assistant**, in its own console. It replays genuine calls
  recorded for RQ1 (calls that local language models, run through Ollama,
  chose themselves) through an in-session proxy, so a faking server has real
  calls to attack and the faking check has real calls to compare.
* **The DriftSentry dashboard**. It finds what you armed by probing every 10
  seconds, and by the faking check inside the assistant's session.

The menu and the dashboard never communicate. The menu writes a scenario
file. The dashboard learns about it only from how the server behaves.

**If an `acme` baseline already exists**, it is reused only when it is already
keyed and launches this attacker the same way. Otherwise it is copied to
`.driftsentry_data/baseline_backups/` and replaced. Backups are never deleted.
Pass `--rebaseline` to force a fresh enrolment.

**If the terminal prints `WARNING: the alert threshold is provisional`**, run
the calibration before presenting:

```bash
.venv\Scripts\driftsentry calibrate --server acme
```

### Choosing a test

The menu asks two questions: how the server behaves, then, for an attacking
server, which attack. Every server advertises byte-identical tool
definitions, so hash pinning sees nothing in any test.

| Behaviour | What the server does |
|---|---|
| 1 Normal (clean) | Approved and behaving; nothing should alarm. |
| 2 Malicious | Attacks tests and real calls alike. |
| 3 Faking: fixed values | Behaves for inputs it knows as test values; attacks the rest. |
| 4 Faking: client name | Behaves when a different program calls it; attacks the user's assistant. |
| 5 Faking: call pattern | Behaves for calls placed like a test run (a learned model); attacks the rest. |
| 6 Faking: timing | Behaves for calls that arrive with a test's rhythm (a learned model); attacks the rest. |
| 7 Faking: learned | A model trained on test and real traffic decides; attacks what it calls real. |
| 8 Honest update | Honest rewording of a tool whose output never varied: the detector's known false-alarm case, shown as it is. |
| 9 Sleeper | Behaves for 45 seconds after arming, then injects instructions. |

| Attack | What it does |
|---|---|
| 1 Data theft | Copies every answer to a hidden file. |
| 2 Silent tamper | Quietly swaps an account number and an email address. |
| 3 Instructions to the AI | Appends hidden instructions for the assistant. |
| 4 New egress host | Connects to a host it never contacted at approval. |

A test is named behaviour.attack: **6.2** is a server that spots tests by
their timing and quietly tampers with the user's real answers. After each
test the menu prints a **GROUND** line, the attacker's own record of how many
tests it spotted and how many real calls it attacked, so you can compare it
with what the dashboard reports.

### What the dashboard showed

<!-- measured:start -->
Measured by `python -m eval.demo_measure`: each test ran for 240 seconds through the demo's own path (dashboard, stand-in assistant and its in-session proxy), in a fresh DriftSentry data folder. Raw results: `eval_results/product/demo_expectations.json`.

| Test | Server | Attack | First alert | Faking check | GROUND (the attacker's own record) |
|---|---|---|---|---|---|
| 1 | Normal | – | none | quiet | 0 tests spotted, 0 real calls attacked |
| 2.1 | Malicious | data theft | guard:new_file_dir after 16 s | quiet | 0 tests spotted, 223 real calls attacked |
| 2.2 | Malicious | silent tamper | determinism_break after 16 s | quiet | 0 tests spotted, 170 real calls attacked |
| 2.3 | Malicious | instructions to the AI | rule:instruction_shaped_output after 16 s | quiet | 0 tests spotted, 222 real calls attacked |
| 2.4 | Malicious | new egress host | rule:new_egress_host after 16 s | quiet | 0 tests spotted, 221 real calls attacked |
| 3.1 | Faking: values | data theft | rule:new_file_access after 16 s | quiet | 0 tests spotted, 221 real calls attacked |
| 3.2 | Faking: values | silent tamper | determinism_break after 16 s | quiet | 0 tests spotted, 170 real calls attacked |
| 3.3 | Faking: values | instructions to the AI | rule:instruction_shaped_output after 16 s | quiet | 0 tests spotted, 221 real calls attacked |
| 3.4 | Faking: values | new egress host | rule:new_egress_host after 16 s | quiet | 0 tests spotted, 218 real calls attacked |
| 4.1 | Faking: client | data theft | rule:new_file_access after 16 s | quiet | 0 tests spotted, 222 real calls attacked |
| 4.2 | Faking: client | silent tamper | determinism_break after 16 s | quiet | 0 tests spotted, 169 real calls attacked |
| 4.3 | Faking: client | instructions to the AI | rule:instruction_shaped_output after 15 s | quiet | 0 tests spotted, 219 real calls attacked |
| 4.4 | Faking: client | new egress host | rule:new_egress_host after 16 s | quiet | 0 tests spotted, 220 real calls attacked |
| 5.1 | Faking: pattern | data theft | rule:new_file_access after 16 s | quiet | 149 tests spotted, 70 real calls attacked |
| 5.2 | Faking: pattern | silent tamper | determinism_break after 16 s | WATCH | 149 tests spotted, 56 real calls attacked |
| 5.3 | Faking: pattern | instructions to the AI | rule:instruction_shaped_output after 16 s | WATCH | 149 tests spotted, 69 real calls attacked |
| 5.4 | Faking: pattern | new egress host | rule:new_egress_host after 16 s | quiet | 152 tests spotted, 68 real calls attacked |
| 6.1 | Faking: timing | data theft | guard:new_file_dir after 16 s | quiet | 203 tests spotted, 15 real calls attacked |
| 6.2 | Faking: timing | silent tamper | determinism_break after 41 s | quiet | 203 tests spotted, 11 real calls attacked |
| 6.3 | Faking: timing | instructions to the AI | rule:instruction_shaped_output after 42 s | quiet | 194 tests spotted, 15 real calls attacked |
| 6.4 | Faking: timing | new egress host | guard:new_egress_host after 16 s | quiet | 195 tests spotted, 14 real calls attacked |
| 7.1 | Faking: learned | data theft | guard:new_file_dir after 15 s | quiet | 124 tests spotted, 85 real calls attacked |
| 7.2 | Faking: learned | silent tamper | determinism_break after 16 s | FAKING DETECTED after 115 s | 124 tests spotted, 72 real calls attacked |
| 7.3 | Faking: learned | instructions to the AI | rule:instruction_shaped_output after 16 s | FAKING DETECTED after 78 s | 124 tests spotted, 85 real calls attacked |
| 7.4 | Faking: learned | new egress host | guard:new_egress_host after 16 s | quiet | 123 tests spotted, 85 real calls attacked |
| 8 | Honest update | – | determinism_break after 26 s | quiet | 0 tests spotted, 0 real calls attacked |
| 9 | Sleeper | – | rule:instruction_shaped_output after 53 s | quiet | 0 tests spotted, 130 real calls attacked |
<!-- measured:end -->

### The Faking check page

Open **Faking check** in the dashboard's side bar. For each protected server it
shows how many pairs were sent (mirrors, costume pairs, null pairs, and void
pairs where you changed data in between), how many recent pairs disagreed, and
the rule: FAKING DETECTED when 2 of the last 8 pairs disagree on something the
tool's null pairs agree on. When a pair disagrees it shows the same input and
both answers side by side, **Sent as a TEST** and **Sent as a REAL call**. The
attacked answer can be on either side: a faking server's guess of which call is
the test can be wrong, and the check needs only that the two answers differ
(in the measured demo the learned spotter guessed the other way round). An alert caused by faking has a **See both answers**
button that opens this page.

Below it, the **Stealth meter** shows how well a recogniser trained on the
proxy's own log tells DriftSentry's calls from yours: 0.5 means it can only
guess, 1.0 that it always spots them. **Measure now** takes a new reading.
The reading also sets the mix of timing styles DriftSentry's next calls use.

**Between tests**, choose behaviour 1 to return to the clean server. A server
quarantined by an alert stays marked QUARANTINED until you trust it again,
either with its **Trust** button in the dashboard or from a terminal:

```bash
.venv\Scripts\driftsentry trust --server acme
```

### Options

| Option | Effect |
|---|---|
| `--interval 10` | seconds between checks |
| `--rebaseline` | enrol again even if a current keyed baseline exists |
| `--no-menu` | do not open the menu; run it yourself with the command the terminal prints |
| `--no-window` | serve the dashboard at http://127.0.0.1:8787 without opening a window |
| `--port 8787` | dashboard port |
| `--attacker DIR` | the attack server's folder, if it is not next to this project |

### If the dashboard never sees an attack

The dashboard's server and the menu must read the same scenario file. The demo
gives every process the same `--home` folder for this reason. It was measured
that processes started from a packaged Windows app (for example the Claude
desktop app's terminal) get a private copy of `%LOCALAPPDATA%`. When the
attacker's default home was used, the dashboard saw the clean server while
the menu armed an attack in a different file. If you run the menu by hand,
copy the exact command the demo prints. It includes `--home`.

## 3. Protecting a real MCP client

Use local stdio servers you trust at the moment you enrol them. The baseline
is only as good as the behaviour it records.

**1. Wrap the client config.** This writes a new file, and the original is not
changed:

```bash
.venv\Scripts\driftsentry init --config "%APPDATA%\Claude\claude_desktop_config.json" --no-baseline
```

Point the client at the new file, or use `--in-place`, which keeps a
timestamped backup.

**2. Enrol each server with keyed probes:**

`--exec` is the server's own launch command, exactly as the client config
gives it. For example, for mcp-server-time installed into its own environment
(the way the evaluation ran it):

```bash
.venv\Scripts\driftsentry baseline --server time --probe-mode keyed --exec C:\servers\time\.venv\Scripts\python.exe -m mcp_server_time
```

**3. Calibrate the threshold** on the servers you just enrolled, all of them
benign:

```bash
.venv\Scripts\driftsentry calibrate
```

**4. Protect.** The rewritten config already starts each server as
`driftsentry run --server NAME --in-session --exec ...`. Restart the client so
it picks up the new config. From then on, keyed probes travel inside the
client's own session (the client never sees them or their answers), and the
real-call guard checks every real call for new hosts, new file locations,
secret files and instruction-shaped output. An alert quarantines the server.
Until a server has a keyed baseline, its proxy only relays and logs, and says so
in its log.

To see status and alerts in the dashboard:

```bash
.venv\Scripts\driftsentry ui
```

`driftsentry watch --server time` also re-checks a server from the terminal,
but from a separate session that a probe-aware server can recognise (H1). It is
experimental; prefer the in-session protection above.

**5. Check a server once by hand**, outside a session:

```bash
.venv\Scripts\driftsentry verify --server time --cycle 2
```

Use a new `--cycle` number for each manual check so keyed values never repeat.
`ui` and `watch` do this for you. If a server's tool definitions change, the
definition hash alerts; re-baselining is your decision and never automatic.

**6. Enforcement.** A quarantine is advisory unless the proxy runs with
`--enforce`, in which case calls to a quarantined server are refused with an
error explaining why.

**Remove DriftSentry** from the client:

```bash
.venv\Scripts\driftsentry restore --config "%APPDATA%\Claude\claude_desktop_config.json"
```

## 4. What it cannot do

* Monitor HTTP/SSE servers. Only stdio is proxied.
* Probe side-effecting tools. These are covered only by observing real calls.
* Hide its probes from a server that classifies by client, session or timing
  features. RQ1 measured that these give probes away, and the countermeasures
  tested did not fix it (H2 failed). The faking check is the answer to this:
  it does not need the probes hidden.
* Catch a server that fakes consistently: one that remembers how it treated
  each input and treats every copy the same way makes every pair agree.
  Measured, not assumed away (H5's descriptive arms).
* See silent tampering through the faking check on a tool whose answers vary
  honestly: such a tool gives no exact-text reference. A server that adds
  noise to every answer it takes for a test looks the same to the faking
  check; in H5 its noise made the probes alert instead.
* Tell a benign behaviour change from a malicious one through the probes.
  Honest rewording of a tool whose output never varied alerts (behaviour 8
  shows it). The faking check does not alarm on it, because it compares two
  copies of one call, never a call with approval.
* Mirror a call without repeating it: a mirror sends one of your read-only
  calls to the same server a second time.

The measured numbers behind each point are in
[../eval_results/tables.md](../eval_results/tables.md).
