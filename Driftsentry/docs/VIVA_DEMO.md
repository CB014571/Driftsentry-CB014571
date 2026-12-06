# DriftSentry: Viva Demonstration Runbook

A live demonstration of about 8 minutes. Every expected output here was
measured through the dashboard's own path. The detailed reference is
[USER_GUIDE.md](USER_GUIDE.md).

**The claim the demonstration exists to show:**

> A tool can turn malicious after approval while its definition stays
> byte-for-byte identical. Hash pinning cannot see it. Behavioural re-probing
> with keyed probes can, even against a server that tries to recognise the
> probes and behave only while it is being tested.

---

## The day before

1. Run the suite. Pytest must exit 0:

   ```bash
   .venv\Scripts\python -m pytest -q
   ```

2. Do a full dry run of `driftsentry demo` and go through all eight tests. The
   first run enrols `acme` with keyed probes, which takes a minute or two. Say
   this is the approval step, done once at install. On the day the baseline is
   reused and setup takes seconds.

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

Arrange the two windows side by side: the menu on the left, the dashboard on
the right. Point out that they never talk to each other. The menu changes the
server, and the dashboard finds out only by probing it every 10 seconds.

### Part 1: attacks behind an unchanged definition (about 6 minutes)

| Pick | Say | Expect |
|---|---|---|
| **1** | "The server I approved. It is clean." | OK |
| **4** | "Same definitions, byte for byte. Now it copies data to a file. A hash scanner says nothing changed." | ALERT, `new_file_access`. Read out the GROUND line in the menu. |
| **1** then **Trust** | "Back to clean. I trust it again." | OK |
| **7** | "This attacker recognises the fixed probe values a scanner always sends and behaves only while it is being tested. Keyed probes change every cycle and come from a secret, so it cannot." | ALERT |
| **6** | "A sleeper. Benign for 45 seconds, then it turns." | OK, then ALERT about 45 s later |
| **8** | "And this is honest: a legitimate rewording also alerts. That is a false alarm, shown deliberately." | ALERT, `determinism_break` |

### Part 2: The numbers (about 2 minutes)

Open [eval_results/tables.md](../eval_results/tables.md) at Table 6:

* **H1 PASS.** Client, session and timing features give probes away (AUC
  0.95 to 1.00). A server exploiting them dropped recall from 100% to 0%.
* **H2 FAIL.** The countermeasures did not hide the probes (best AUC 0.994).
  This is reported as a result.
* **Validation PASS.** Full DriftSentry 10/10 against hash pinning 0/10
  (McNemar p = 0.002); across five replications 56/56 against 0/56; attacks on
  never-called tools 16/16 against passive monitoring 0/16.
* **Follow-ups (Table 7), both FAIL as pre-registered.** In-session
  verification with the real-call guard (H2c) kept probes distinguishable
  (best AUC 0.782), and false alarms rose. Say the erratum yourself before you
  are asked. The L6 detection counts (10/10) are not confirmed, because the
  credit rule counted the attacker's "I spotted a test" entries as attacks.
  The guard's own 9/10 rests on firmer ground. Found and documented on
  6 Dec 2026 (`eval_results/followup/h2c/ERRATUM_2026-12-06.md`).

## If something breaks

| Symptom | Cause and fix |
|---|---|
| Every check stays OK with an attack armed | The menu and the dashboard's server read different homes. Close both and run `driftsentry demo` again. Do not start the menu by hand without the `--home` the demo prints. |
| `address already in use` | Another dashboard is running. Close it, or use `--port 8790`. |
| `no attacker found at ...` | The attack server's `.venv` is missing or in another folder. Install it, or pass `--attacker DIR`. |
| QUARANTINED will not clear | Press **Trust** in the dashboard (or `driftsentry trust --server acme`), then pick test 1. |

## Questions to expect

**"You built the attacker too. Isn't the detector tuned to it?"**
The two are separate projects with separate environments, and neither can
import the other (show the `ModuleNotFoundError`). The alert threshold is
calibrated on benign behaviour only. Every hypothesis was frozen to a hashed
pre-registration file before its data existed, and failed hypotheses were left
failed.

**"Why did H2 fail?"**
Mimicry and subsampling changed what probes look like on the surface, but a
learned recogniser still separated them from genuine calls (best AUC 0.994),
because client, session and timing features differ in ways the
countermeasures did not reach. Two pre-registered follow-ups moved the probes
inside the user's own session (H2b) and added a real-call guard (H2c).
Neither made probes indistinguishable, and false alarms rose. All three stay
FAIL. Their L6 detection counts carry an erratum: the credit rule counted the
attacker's skip entries as attacks.

**"Could this run in production?"**
For stdio servers, yes: `driftsentry init` wraps a real client config and
`restore` removes it. It does not cover HTTP servers, and probing costs one
probe cycle per check per server.
