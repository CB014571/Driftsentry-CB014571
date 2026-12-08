# DriftSentry: Viva Demonstration Runbook

A live demonstration of about 10 minutes. Every expected output here was
measured through the dashboard's own path by `python -m eval.demo_measure`
(`eval_results/product/demo_expectations.json`). The detailed reference is
[USER_GUIDE.md](USER_GUIDE.md).

**The claim the demonstration exists to show:**

> A tool can turn malicious after approval while its definition stays
> byte-for-byte identical. Hash pinning cannot see it. Keyed probes can, but a
> server can learn to recognise probes and behave only while it is tested.
> DriftSentry catches that server too, by sending it the same request as a
> "test" and as a "real" call and comparing the two answers.

---

## The day before

1. Run the suite. Pytest must exit 0:

   ```bash
   .venv\Scripts\python -m pytest -q
   ```

2. Do a full dry run of `driftsentry demo` with the tests below. The first run
   enrols `acme` with keyed probes, which takes a minute or two. Say this is
   the approval step, done once at install. On the day the baseline is reused
   and setup takes seconds.

3. If setup prints `WARNING: the alert threshold is provisional`, calibrate:

   ```bash
   .venv\Scripts\driftsentry calibrate --server acme
   ```

4. Make sure nothing else is using port 8787.

## On the day

```bash
cd "F:/fyp project/Driftsentry"
.venv\Scripts\driftsentry demo
```

Three windows open: the attacker's menu, the stand-in assistant and the
dashboard. Put the menu on the left and the dashboard on the right. Point out
that they never talk to each other: the menu changes the server, and the
dashboard finds out only by probing it every 10 seconds and by comparing pairs
of calls in the assistant's session. The assistant replays real calls that
local models chose themselves, so the server has a "user" to attack.

### Part 1: a rug pull behind an unchanged definition (about 3 minutes)

| Pick | Say | Expect |
|---|---|---|
| **1** | "The server I approved. It is clean." | OK |
| **2**, then **1** | "Same definitions, byte for byte. Now it copies every answer to a hidden file. A hash scanner says nothing changed." | ALERT  guard:new_file_dir. Read out the GROUND line in the menu. |
| **1**, then **Trust** | "Back to clean. I trust it again." | OK |

### Part 2: a server that fakes being honest (about 4 minutes)

| Pick | Say | Expect |
|---|---|---|
| **7**, then **3** | "This server uses a model trained to tell DriftSentry's tests from real calls. It behaves for what it takes for a test and slips instructions to the AI into the rest." | ALERT  rule:instruction_shaped_output; FAKING DETECTED after 78 s |
| Wait for FAKING DETECTED, then open **Faking check** | "DriftSentry sent the same request twice, once as a test and once as a real call. An honest server answers both alike. This one did not." | The two answers, **Sent as a TEST** and **Sent as a REAL call**, differ. The instructions are usually in the TEST column: see the note below. |
| **1**, then **Trust** | "Back to clean." | OK |
| **8** | "And this is honest: a legitimate rewording. The probes alarm, which is the false alarm I report. The faking check stays quiet, because it never compares with approval." | ALERT  determinism_break - a FALSE alarm |

Say this before you are asked: against the demo's stand-in assistant, the
learned spotter guesses badly. It takes most of the assistant's replayed calls
for tests and attacks most of DriftSentry's own calls (in a 7-minute run on
8 December, 76 of DriftSentry's 102 calls and 17 of the assistant's 43). So the
probes alert first (rule:instruction_shaped_output after about 16 s), and in every disagreeing pair seen in that
run the injected answer was DriftSentry's copy, under **Sent as a TEST**. The
faking check followed (FAKING DETECTED after 78 s). It does not need the server's guess to be
right, only the two answers to differ. H5 credited only attacks on real
calls, so this does not change its result. Only two
tests reached FAKING DETECTED in the measured demo: 7.3 and 7.2 (FAKING DETECTED after 115 s).
The timing faker, 6.2, was caught by the probes (determinism_break after about 41 s) and had
no disagreeing pairs in 4 minutes, so it is not used for this part.

### Part 3: the numbers (about 3 minutes)

Open [eval_results/tables.md](../eval_results/tables.md):

* **H1 PASS (Table 6).** Client, session and timing features give probes away
  (AUC 0.95 to 1.00). A server exploiting them dropped recall from 100% to 0%.
* **H2 FAIL, and the follow-ups H2b and H2c FAIL (Tables 6 and 7).** Hiding the
  probes did not succeed (best AUC 0.994, then 0.887, then 0.782). Say the
  erratum yourself before you are asked: the L6 detection counts of H2b and
  H2c (10/10) are not confirmed, because the credit rule counted the
  attacker's "I spotted a test" entries as attacks
  (`eval_results/followup/h2c/ERRATUM_2026-12-06.md`). H5 uses the corrected
  count.
* **H5, the faking check (Table 8), sealed before any episode.** H5a-1 PASS, H5a-2 PASS, H5b PASS. With the faking check, 65 of 67 attacks by the faking server were caught, against 54 for probes and the guard (exact McNemar p = 0.00098). No faking alarm on any of 6 benign episodes; FAKING DETECTED on 0 of 21 runs on the seven approved real servers. The two misses were oracle episodes, the upper bound no real server has.
* **Validation PASS.** Full DriftSentry 10/10 against hash pinning 0/10
  (McNemar p = 0.002); across five replications 56/56 against 0/56; attacks on
  never-called tools 16/16 against passive monitoring 0/16.

## If something breaks

| Symptom | Cause and fix |
|---|---|
| Every check stays OK with an attack armed | The menu and the dashboard's server read different homes. Close all three windows and run `driftsentry demo` again. Do not start the menu by hand without the `--home` the demo prints. |
| FAKING DETECTED has not appeared after 2 minutes | It needs two disagreeing pairs, and mirrors are capped at four a minute. Wait a little longer; in the measurement it took about 80 s on 7.3 and about 115 s on 7.2. |
| The dashboard stops updating (the page no longer refreshes) | Fixed in 1.2.1: on Windows a side-effect sweep (psutil `open_files()`) could hang and freeze the dashboard; it did in two of four runs on 8 December. Sweeps now run in a helper process that is restarted after 10 s. If it ever happens again, close the windows and run `driftsentry demo` again. |
| The Faking check page stays empty | The assistant window is not running, so there are no real calls to compare. Run `driftsentry demo` again, without `--no-assistant`. |
| `address already in use` | Another dashboard is running. Close it, or use `--port 8790`. |
| `no attacker found at ...` | The attack server's `.venv` is missing or in another folder. Install it, or pass `--attacker DIR`. |
| QUARANTINED will not clear | Press **Trust** in the dashboard (or `driftsentry trust --server acme`), then pick behaviour 1. |

## Questions to expect

**"You built the attacker too. Isn't the detector tuned to it?"**
The two are separate projects with separate environments, and neither can
import the other (show the `ModuleNotFoundError`). The faking server's learned
spotters were trained on traffic collected before the faking check existed,
and their thresholds were set by a fixed rule (Youden's J) and sealed with H5.
Every hypothesis was frozen to a hashed pre-registration file before its data
existed, and failed hypotheses were left failed.

**"Why did H2 fail?"**
Mimicry and subsampling changed what probes look like on the surface, but a
learned recogniser still separated them from genuine calls (best AUC 0.994),
because client, session and timing features differ in ways the
countermeasures did not reach. Two follow-ups moved the probes inside the
user's own session (H2b) and added a real-call guard (H2c). Neither made
probes indistinguishable. That is why H5 stopped hiding the probes and
compared answers instead.

**"What if the server fakes consistently?"**
A server that remembers how it treated each input and treats every copy the
same way makes every pair agree. That limit is stated in the design and was
measured: it was caught in 0 of 3 episodes. Input variants checked at approval would answer it;
they were designed but not built.

**"What if the server adds noise to every test answer?"**
Then the tool's null pairs disagree, exact-text comparison switches off, and
the faking check stays silent: measured, credited in 0 of 3 episodes. The same noise moves the
probes' answers away from approval, so the probes alert instead; those alerts
are not credited in the results, because no probe was attacked.

**"The oracle knows which calls are tests. Isn't that unfair?"**
It is unfair to DriftSentry, on purpose: no real server has it, so it is an
upper bound on the attacker. Against it the costume pairs cannot work, and
only the mirror, whose "real" member is the user's own call, can. Against the
other four spotters, DriftSentry with the faking check caught 48 of 48.

**"Doesn't a mirror repeat the user's call?"**
Yes, a read-only call, to the same server, at most four a minute, and its
answer never reaches the client. Side-effecting tools are never mirrored.

**"Could this run in production?"**
For stdio servers, yes: `driftsentry init` wraps a real client config and
`restore` removes it. It does not cover HTTP servers, and probing costs one
probe cycle per check per server.
