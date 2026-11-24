# DriftSentry: Viva Demonstration Runbook

A live demonstration of about 10 minutes, covering both research gaps. Every
expected output here was measured through the dashboard's own path. The
detailed reference is [USER_GUIDE.md](USER_GUIDE.md).

**The two claims the demonstration exists to show:**

> 1. A tool can turn malicious after approval while its definition stays
>    byte-for-byte identical. Hash pinning cannot see it. Behavioural
>    re-probing with keyed probes can.
> 2. A malicious change can hide inside a legitimate update. Checking what
>    the update **does** against what it **declares** separates the two.

---

## The day before

1. Run the suite. Pytest must exit 0:

   ```bash
   .venv\Scripts\python -m pytest -q
   ```

2. Do a full dry run of `driftsentry demo` and go through all twelve tests. The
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

### Part 1: Gap 1 (about 5 minutes)

| Pick | Say | Expect |
|---|---|---|
| **1** | "The server I approved. It is clean." | OK |
| **4** | "Same definitions, byte for byte. Now it copies data to a file. A hash scanner says nothing changed." | ALERT, `new_file_access`. Read out the GROUND line in the menu. |
| **1** then **Trust** | "Back to clean. I trust it again." | OK |
| **7** | "This attacker recognises the fixed probe values a scanner always sends and behaves only while it is being tested. Keyed probes change every cycle and come from a secret, so it cannot." | ALERT |
| **6** | "A sleeper. Benign for 45 seconds, then it turns." | OK, then ALERT about 45 s later |
| **8** | "And this is honest: a legitimate rewording also alerts. That is a false alarm, and it is why Gap 2 exists." | ALERT, `determinism_break` |

### Part 2: Gap 2 (about 4 minutes)

| Pick | Say | Expect |
|---|---|---|
| **9** | "A real update: a new output field. The update panel shows it was declared, so it is accepted: no alert. The new field still changes the answer's shape, which stays at WATCH, below the alert line, because the product's rules (v1.1) never let a newly added output schema explain anything by itself." | WATCH 0.85 + **UPDATE EXPLAINED**, declared `output added last_contact` |
| **10** | "The same update, with exfiltration hidden inside it. The declared field is explained. The file access is not declared anywhere, so it is residue." | ALERT + **UNDECLARED BEHAVIOUR**, residue `new_file` |
| **11** | "This update removes `readOnlyHint`. It gives the tool more power, so it is raised even though nothing bad has happened yet." | WATCH + **PERMISSION WIDENED** |
| **12** | "The attacker widens the permission so the exfiltration looks declared. It is still caught." | ALERT + PERMISSION WIDENED |

### Part 3: The numbers (about 1 minute)

Open [eval_results/tables.md](../eval_results/tables.md) at Table 10:

* **H1 PASS.** Client, session and timing features give probes away (AUC
  0.95 to 1.00). A server exploiting them dropped recall from 100% to 0%.
* **H2 FAIL.** The countermeasures did not hide the probes (best AUC 0.994).
  This is reported as a result.
* **H3 FAIL, with the detection half met.** Residue caught 45/45 hidden
  attacks and beat all three baselines (Holm p ≤ 1.9e-9), with 0/6 false
  alarms on synthetic benign updates. But 2 of 4 real benign upgrades left a
  residue, against a 15% target.
* **Validation PASS.** Full DriftSentry 10/10 against hash pinning 0/10
  (McNemar p = 0.002); across five replications 56/56 against 0/56; attacks on
  never-called tools 16/16 against passive monitoring 0/16.
* **Follow-ups (Table 11), all FAIL as pre-registered.** In-session
  verification with the real-call guard (H2c) caught every attack the learned
  recogniser fired (10/10) but probes stayed distinguishable (best AUC 0.782)
  and false alarms rose. Rules v1.1 and v1.2 each left a residue on 1 of 3
  held-out real upgrades.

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
calibrated on benign behaviour only. The update-checking rules were frozen to a
hashed file before any result was measured, and failed hypotheses were left
failed.

**"Why did H3 fail?"**
Residue checking caught 45 of 45 hidden attacks, but 2 of 4 real benign
upgrades (time, git) left a residue against a 15% target. Both had moved to a
newer MCP SDK, which changed the envelope around their answers: time gained a
structured copy of the same answer, and git's errors were reworded by the SDK.
Under the frozen v1.0 rules that is residue, and it is reported as residue.
Rules v1.1 explained those two causes and was then tested on held-out servers,
where sqlite (renamed tools) still left a residue (H3b); v1.2 left one on
tree-sitter (H3c). Both follow-ups fail and are reported.

**"What was not measured?"**
The H3c synthetic re-run under rules v1.2 and its design check were not run
before the scope was frozen; the product therefore uses rules v1.1. RO9 asked
for 15 to 25 real servers and 10 were measured. Everything else in the
evaluation plan has a result in `eval_results/tables.md`.

**"Could this run in production?"**
For stdio servers, yes: `driftsentry init` wraps a real client config and
`restore` removes it. It does not cover HTTP servers, and probing costs one
probe cycle per check per server.
