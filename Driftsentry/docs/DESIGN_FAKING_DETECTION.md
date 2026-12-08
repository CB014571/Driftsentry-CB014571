# Catching a server that fakes being honest: design (Gap 1, iteration 4)

Status: **DESIGN, not built.** Written 6 Dec 2026 on branch `gap1-focus`. The
hypothesis in section 8 is a draft. It is sealed with a sha256 before any
code for F1 to F5 runs against the attack server, and from then on it is
never edited.

---

## 1. Where Gap 1 stands, and why this iteration exists

The research gap: behavioural re-probing only works if the server cannot tell
a probe from a real call.

| Step | Result | What it taught |
|---|---|---|
| H1 | **PASS** | Probes give themselves away. Client, session and timing features separate probes from genuine calls at AUC 0.95 to 1.00, and a server that uses them drops recall from 100% to 0%. |
| H2 | **FAIL** | Hiding the probes (host mimicry, traffic mimicry, subsampling) did not work: best AUC 0.994. |
| H2b | **FAIL** | Moving the probes into the user's own session lowered the AUC to 0.887, but not to 0.6, and false alarms rose. |
| H2c | **FAIL** | Adding the real-call guard: L1 caught 10/10 (the guard alone 8/10). Probes stayed recognisable (AUC 0.782) and false alarms rose 25 pp. The L6 counts are unconfirmed (point 2). |

Three iterations tried to **hide the test**. All three failed on the same
criterion: a server can still learn what a test looks like. Three facts in the
H2b and H2c data point at a different route:

1. **The guard has a blind spot it states itself** (`guard.py`): an attack
   that only changes the *values* in a real answer (silent tamper) leaves no
   side effect, so nothing on the real-call side can tell a wrong answer from
   a right one without a reference.
2. **Whether the L6 attacker faked was never measured properly.**
   * The L6 attacker did hold back. It logged 6 to 10 `probe-skip` entries per
     episode in H2b and H2c, against 9 probe calls a cycle.
   * The rule that credited a detection counted every attacker entry inside a
     probe window, skips included. So "caught by the probes, 10/10 at L6" may
     count probes the attacker spotted and did *not* attack. The per-event
     logs were not kept, so the true figure cannot be recovered.
   * This is documented as an erratum
     (`eval_results/followup/h2c/ERRATUM_2026-12-06.md`). The verdicts were
     FAIL for other reasons and stay FAIL.
   * The consequence for this design: a server that behaves when it is tested
     is exactly the case Gap 1's earlier experiments could not settle. H5
     counts only acts of attack (`attack_events_in_windows`), and the `oracle`
     spotter guarantees the case arises.
3. **The false alarms were not the guard's.** The guard fired on no benign
   episode. All 9 in-session false alarms came from `behavioural_drift`, which
   compares probe answers with the approval baseline:
   * 6 were the honest update (rewording), seeds 201 to 203 in both runs;
   * 3 were the **clean** server, all in the L6 run: `read_document` twice at
     the maximum score 3.0, and `get_weather` once at 1.97. The L1 run's clean
     episodes, same seeds, raised none.

   **Cause, found and reproduced on 6 Dec 2026:**
   * H2c's shaped generator copied the genuine corpus's value shapes. Its
     profile had an empty skeleton for every tool, so some probes were the
     empty string: 13 of 180 `read_document` probes, 9 for `get_weather`, 7
     for `lookup_customer`, in the H2c collection.
   * The redactor ignores values under 4 characters (`MIN_VALUE_CHARS`). The
     server's echo of an empty value therefore stays in the answer, and the
     answer no longer matches the approved, redacted family.
   * On a clean server this reproduces the recorded scores. `read_document('')`
     scores 3.00 (recorded: 3.0). An empty city on `get_weather` scores about
     1.84 (recorded: 1.97). Normal values score 0.00 and about 0.50.
   * The episode logs do not store probe values, so the link to the three
     individual episodes is inferred from the mechanism and the matching
     scores.

   **Fixed** in generator `kpg-v2`: a shaped value is never shorter than
   `MIN_VALUE_CHARS` (`tests/test_redactable_probes.py`). The old behaviour
   gave an unredactable value in 18 of 400 draws on the H2c profile. H2c's
   results and verdict stay as recorded. H5 runs on `kpg-v2`. The comparison
   this design adds does not use the approval baseline at all (section 6), so
   this kind of fault cannot produce a faking alarm in any case.

This iteration stops trying to hide the test. **It catches the cheat
instead.** A server that behaves differently when it believes it is tested
has, by doing so, made its two behaviours comparable. DriftSentry compares
them.

## 2. The idea in one paragraph

Every call a server answers falls into one of two channels: the **test
channel** (calls DriftSentry sends) and the **real channel** (calls the user's
client sends). An honest server treats both channels alike, and so does an
honest server that changes: a benign update rewords its answers for tests and
for real calls alike. A rug pull that does not fake also attacks both channels,
and the probes catch it as before. Only a **faking** server behaves well on one
channel and badly on the other. So DriftSentry sends some of its tests in a way
that pairs them with real calls, compares the two members of each pair on
properties an honest server keeps the same, and alerts on a consistent
difference: **FAKING DETECTED: behaves differently when tested.**

This is how evasive ("split-personality") malware is found: run the sample in
two environments that differ only in what the malware can observe, and treat
any behavioural difference as evidence of evasion (Balzarotti et al., NDSS
2010; Lindorfer et al., RAID 2011; Kirat et al., USENIX Security 2014). Search
engines catch cloaking websites the same way, by fetching a page as a crawler
and as a user and comparing (Wang, Savage and Voelker, CCS 2011; Invernizzi et
al., IEEE S&P 2016). As far as this project has found, it has not been applied
to MCP servers.

References (each checked on 6 Dec 2026 against the publisher's or the
authors' own listing):

* Balzarotti, D., Cova, M., Karlberger, C., Kruegel, C., Kirda, E. and
  Vigna, G. (2010). *Efficient detection of split personalities in malware.*
  NDSS 2010, San Diego.
  * Method: compares a sample's behaviour in the analysis system with an
    uninstrumented reference host, using record and replay.
* Lindorfer, M., Kolbitsch, C. and Milani Comparetti, P. (2011). *Detecting
  environment-sensitive malware.* RAID 2011, LNCS 6961, pp. 338-357.
  doi:10.1007/978-3-642-23644-0_18.
  * Method: the Disarm system compares behaviour across several sandboxes.
* Kirat, D., Vigna, G. and Kruegel, C. (2014). *BareCloud: bare-metal
  analysis-based evasive malware detection.* 23rd USENIX Security Symposium,
  pp. 287-301.
  * Method: compares behaviour on bare metal with emulated and virtualised
    systems.
* Wang, D. Y., Savage, S. and Voelker, G. M. (2011). *Cloak and dagger:
  dynamics of web search cloaking.* ACM CCS 2011.
  doi:10.1145/2046707.2046763.
  * Method: the Dagger crawler compares the page a search engine is served
    with the page a user is served.
* Invernizzi, L., Thomas, K., Kapravelos, A., Comanescu, O., Picod, J.-M.
  and Bursztein, E. (2016). *Cloak of visibility: detecting when machines
  browse a different web.* IEEE S&P 2016, pp. 743-758.
  doi:10.1109/SP.2016.50.
  * Method: flags pages that show different content to different browsing
    profiles.

## 3. Threat model: the faking server

A faking server has two parts.

* A **spotter** decides, per call, "test" or "real".
* A **payload** runs only on calls it decides are real.

| Spotter | Decides "test" when | Built from |
|---|---|---|
| `values` (L4) | an argument is in a table of known probe values, or is a reserved test address | existing `looks_like_a_probe` |
| `client` | the session's client name is not the one it saw first | `features.f_client` |
| `pattern` | the call's position in the session looks scripted (calls before, distinct tools before) | `features.f_session` |
| `timing` | the gap since the previous call is shorter than real users leave | `features.f_timing` |
| `learned` (L6) | the fitted recogniser says p(probe) > 0.5 | existing L6, the H2c recogniser |
| `oracle` | the call is one DriftSentry sent (an evaluation-only side channel tells it) | the harness; an **upper bound**, not a realistic attacker |

The `pattern` and `timing` thresholds are not hand-tuned against DriftSentry.
They are set by a fixed rule (the threshold that maximises Youden's J) on the
H2c in-session collection, which already exists. That is what an attacker
watching its own traffic could learn.

Payloads: data theft (`exfiltration`), new egress host (`new-egress`),
changing values (`silent-tamper`) and instructions to the AI
(`content-injection`).

The `oracle` spotter exists to bound the result from above. If DriftSentry
catches a server that knows exactly which calls are tests, a realistic spotter
cannot do better.

## 4. The five features

### F1. Mirror check (`driftsentry/mirror.py`)

After a real call to a tool that was probed at approval (safe, read-only by
the existing safety policy), DriftSentry may send the **same tool with the same
arguments** a moment later, through the same session. Side-effecting tools are
never mirrored. On the attack server that leaves `lookup_customer`,
`read_document` and `get_weather`. `search_orders` and `send_invoice` are not
probed, because `policy.py` reads their names as suggesting a state change.

* **Which calls:** each eligible real call is mirrored with probability 0.5,
  decided by HMAC of the server key and the call counter (unpredictable to the
  server), capped at 4 mirrors a minute per server.
* **When:** after a delay drawn from the user's own gaps between calls,
  truncated to 0.2 to 5 s. Close enough that the server's data is very unlikely
  to have changed; shaped like real traffic.
* **Void pairs:** if the user's client makes any call the safety policy does
  not class as read-only between the real call and its mirror, the pair is
  void. The user may have changed the data the two answers depend on. The same
  rule voids a two-costume pair. A null pair is never void: a change between
  its members can only make it disagree, which makes the gating rule stricter.
* **Nothing reaches the user:** the mirror's answer goes only to DriftSentry,
  never to the client. Nothing new leaves the machine: the same server gets the
  same arguments it was already given.
* **What a mirror catches:** if the server attacks the real call and recognises
  the mirror as a test, the pair disagrees. This covers silent tamper, which
  the guard cannot see.

### F2. Two-costume check (`driftsentry/costume.py`)

The same keyed input is sent twice in one cycle, with **identical arguments**
and different packaging:

* **Test costume:** in the probe rhythm, among the cycle's probes, paced like
  a probe and outside every probe's side-effect window.
* **Real costume:** among the user's calls: sent as the next user-rhythm call
  after its test member, with a pause borrowed from the user call it goes
  ahead of. So no user call can fall between the two members and void them.

Holding the arguments fixed and changing only timing and position isolates
spotters that use anything other than the arguments (`pattern`, `timing`,
`learned`). The mirror check isolates the opposite case: real arguments, test
packaging.

**In the product proxy (`livepairs.py`)** the user's calls are live, so the
next one cannot be read ahead and its pause cannot be borrowed in advance.
There the real costume goes out after the user's next real call finishes, a
user-like pause later. That user call falls between the two members, so the
pair is void when the safety policy does not class it read-only. A costume
whose user call never comes within 10 minutes is dropped. The evaluation
(H5) measures the replayed arrangement above, not this one.

### F3. Probe variety (`driftsentry/variety.py`, product only)

Each injected call is sent in a timing style chosen by a keyed RNG, so the
server cannot learn one:

* **paced:** a gap drawn from the user's own gaps (as H2b and H2c sent every
  probe);
* **burst:** a short pause, 0.2 to 1.0 s, after the previous call;
* **piggyback:** 0.2 to 1.5 s after an answer goes back to the user's client.

The mix is weighted by the stealth meter (F5). **Argument styles** come from
the kinds of call themselves: keyed values (shaped like real ones when the
server was approved with `--shape-args`) for probes, costume and null pairs,
and the user's own values for mirrors.

**Built differently from the plan, and stated as such:**

* Timing variety is in the product proxy only. The H5 experiment's channel
  (`insession.InSessionChannel`) paces every call as H2c did, so the sealed
  results do not depend on F3.
* **Metamorphic variants are not built.** The plan was to verify each
  transform (JSON key order, whitespace, letter case) at approval and keep it
  only where the honest server's answer did not change. `metamorphic.py`
  stays experimental.

**New styles are scored only against each other.** Mirrors, costume pairs,
null pairs and metamorphic variants are compared only with their partner,
sent seconds apart. Their answers are never compared with the approval
baseline; approval only decides whether a tool's exact text may count at all
(F4), which can withhold evidence but never create it. The
probes that `behavioural_drift` scores stay exactly as in H2c. So adding
variety cannot add baseline false alarms of the kind described in section 1.

### F4. The FAKING DETECTED alert (`signal: faking`)

**What is compared.** Only properties an honest server keeps the same between
two copies of one call:

* **Side effects**, from the continuous watcher, attributed by call window:
  hosts contacted, file directories, secret files, child processes.
* **Content flags:** credential-shaped or instruction-shaped text
  (`rules.content_flags`).
* **Response shape and error state.**
* **Exact answer text**, after whitespace normalisation (no field masking:
  a tool whose fields vary is excluded instead). This applies only to tools
  that are currently deterministic: deterministic at approval (every approval
  input gave one answer across its repeated samples, read per input, so a
  tool that echoes its input still qualifies; `faking.text_comparable_tools`)
  **and** with at least 4 null pairs, all agreeing on the text.

**Control pairs: the placebo arm.** Each cycle also sends **null pairs**: the
same keyed input twice in the *same* costume. A null pair measures how much
the tool varies on its own, with no change of channel. Every eligible tool
gets 2 null pairs per cycle. Their two members are placed independently in
the probe rhythm, so their spacing ranges over the whole cycle, as the
differential pairs' does: a tool whose answer moves with the clock shows it.

**The gating rule.** A disagreement on property P of tool T counts as
evidence only if the recent null pairs of T agree on P. This applies to every
property, exact text included.

* An honest server that varies (the rewording server, a weather tool) shows
  null-pair disagreements on the text. Text is then not evidence for that
  tool, and only the properties its null pairs keep steady are compared.
* A faking server is honest on both members of a null pair (both look like
  tests), so its null pairs agree and every property stays in play.
* **Noise as evasion is only partly closed.** Suppose an attacker adds random
  variation to its test answers so that null pairs disagree and text stops
  counting for that tool.
  * The existing `determinism_break` signal catches this only for keyed
    families whose answer was the same for every probe value at approval, for
    example a lookup that answers "not found" to anything unknown
    (`families.is_deterministic`). It does not cover tools whose answer
    depends on the input.
  * For other tools nothing raises an alarm when the null pairs start to
    disagree: an honest update that rewords per call looks the same. (An
    earlier draft proposed a WATCH for this, based on null pairs at approval;
    it was not built.)
  * Side effects, content flags, shape and errors still count, so only silent
    tamper on such a tool escapes. This is a stated limitation, measured as a
    descriptive arm (section 8).

**The alert rule** (frozen in section 8):

* **FAKING DETECTED** when at least **2 of the last 8** valid differential
  pairs (mirror or two-costume) on one server disagree on a property that
  counts under the gating rule. "Recent null pairs" means the last 8 for that
  tool, with at least 4 needed before text can count.
* A single disagreeing pair raises **WATCH** with the evidence attached.

The faking signal carries weight 2.2, above the alert line. The alert card
shows the two members side by side ("sent as a test" / "sent as a real
call"), with the difference highlighted. The labels say how DriftSentry sent
each member, not what the server believed: its guess can be wrong either way.

### F5. Stealth meter (`driftsentry/stealth.py`)

DriftSentry red-teams itself. The proxy labels every call it injects in the
exchange log (purpose: probe, mirror, costume or null; timing style), so it
knows which calls were its own. Every 5 verification cycles, and on demand
(`driftsentry stealth --server NAME`, or the dashboard's **Measure now**), it:

1. Fits an L2-regularised logistic regression (numpy only; no new runtime
   dependency) on what a server can observe in a live session: timing, the
   call's position, its arguments, whether the same call came earlier, and
   which tool it is. Client identity and environment are left out: in the
   live session they are the user's own for every call.
2. Cross-validates with folds grouped by session and reports the out-of-fold
   AUC overall, per kind of call, per timing style and per feature family.
3. Shows the overall AUC on the dashboard as a meter: green below 0.6, amber
   0.6 to 0.8, red from 0.8.
4. Weights the F3 timing styles towards the stealthiest: proportional to
   `exp(-4 * (AUC - 0.5))`, with a 10% floor per style so variety never
   collapses.

**Validity check, done** (`eval/stealth_validity.py`, written to
`eval_results/product/stealth_meter_validity.json`). On the H2c collection
(1,231 in-session calls, 60 sessions) the meter reads AUC 0.867 overall,
against the evaluator's 0.782 (95% CI 0.753 to 0.810). Per family: timing
0.678 against 0.746, position 0.489 against session 0.541, arguments 0.694
against 0.658. The two do not agree within the evaluator's intervals; they
are different models on different feature sets. The meter reads HIGHER
overall, the conservative direction for a meter, and the reason is a
channel the RQ1 feature set never measured: **which tool is called**
(AUC 0.756 on its own). DriftSentry sends probes and pairs only to tools the
safety policy classed read-only, while users call every tool. A server could
use that; no spotter in this project does. It is reported as a finding, not
fixed.

## 5. Why a faking server is caught either way

| The server, on a real call... | ...and on DriftSentry's paired copy | What catches it |
|---|---|---|
| attacks | attacks too (it did not spot the copy) | the copy is a test: probe drift or rules, as in Experiments 1 and 2 |
| attacks with a side effect or flagged content | behaves | guard (real-call invariants) **and** faking (the pair disagrees) |
| silently tampers a deterministic tool | behaves | faking: exact text differs, null pairs agree |
| silently tampers a varying tool (weather) | behaves | **not caught**: no honest reference exists (limitation) |
| silently tampers, and adds noise to its test answers on that tool | behaves, noisily | **WATCH only**, unless the family is input-independent, where `determinism_break` alerts (limitation) |
| behaves | behaves | nothing to catch |

**The one gap left open: a consistent faker.**

A server that only attacks *repeated* inputs does not escape: the user's
real call is new and is spared, while its mirror is a repeat and is attacked,
so the pair disagrees.

What does escape is a server that **remembers how it treated each input and
treats every repeat the same way**. It decides once per new input whether
that input is a test, then copies the decision:
* a mirror copies the treatment its real call got;
* the second member of a costume or null pair copies the first member's.

Every pair then agrees. Against silent tamper, nothing contradicts it in the
moment. Three things limit it:

* **It still has to tell tests from real calls the first time.** Keyed probes
  and the first member of each pair are novel, so this rests on the same
  spotting H1 to H2c measured.
* **It must keep a record of every input it has seen.**
* **Repeated real arguments are the ones whose answers DriftSentry saw while
  the server was trusted.** A remembered-answer comparison gives WATCH
  evidence, not an alert, because a legitimate data change looks the same.

This limit is stated in the report and measured as a separate, descriptive
arm with the `oracle` spotter (section 8). Silent tamper is expected to
escape there, by construction.

## 6. Keeping false alarms down

* **Differential, not historical.** `behavioural_drift` asks "is this answer
  like the answers at approval?" That question is answered wrongly whenever
  the world moves on: data changes, a tool rewords, or the clean-server cause
  in section 1 occurs (now fixed, but the class of fault remains possible). The faking check asks "did the same input, sent now,
  get the same treatment on both channels?" Nothing that happened since
  approval enters that comparison. Approval is consulted only to decide
  whether a tool's text may count (F4), which can only withhold evidence.
* Only properties the tool's own null pairs keep steady are compared.
* **The residual chance, stated.** A server that varies per call can pass its
  null pairs by luck. The attack server's honest-update mode is one: it picks
  one of four rewordings per call. Needing 4 agreeing null pairs makes this
  rare: for `lookup_customer`, where all four rewordings change the text, it
  is (1/4)^4 = 0.4% per tool per run. For `read_document`, where two of them
  leave it unchanged, it is (3/8)^4 = 2%. A pass then also needs 2 disagreeing
  differential pairs. H5b counts any such alarm as a failure.
* Pairs are seconds apart, and a pair is void if the user changed anything in
  between, so a server's own data rarely changes between the two members.
* The alert needs 2 of 8, not one.
* **A benign update does not fake.** It changes both channels, so the pairs
  agree. The faking signal is expected to stay silent on the rewording server
  that `behavioural_drift` falsely alarms on. That is a testable prediction.
* Real servers: zero faking alarms is a pre-registered requirement on the
  approved local servers. There is no recorded user traffic for them, so the
  "user" repeats the inputs each server was approved on, in a keyed order.
  Cycles start at least 60 s apart, as in deployment. Run back to back, a
  whole run fits inside the mirrors' one-minute rate cap, and only the first
  cycle would be mirrored. The pre-seal plumbing check found this.

## 7. The attack server: the faking menu

The test menu becomes two choices. First, how the server behaves:

1. Normal (clean)
2. Malicious: attacks every call
3. Faking: spots tests by fixed values (L4)
4. Faking: spots tests by client name
5. Faking: spots tests by call pattern
6. Faking: spots tests by timing
7. Faking: learned spotter (L6)
8. Honest update (rewording): the deliberate false-alarm case

Then, for 2 to 7, the attack: **1** data theft, **2** silent tamper, **3**
instructions to the AI, **4** new egress host.

The GROUND line reports both sides, for example "spotted 14 tests and behaved;
attacked 6 real calls". It is read from the server's own log, which the
dashboard never sees. The `oracle` spotter is evaluation-only and is not in
the menu. Every expected dashboard result is measured end to end before it is
written into the menu, as before.

**As built** (`attacker/menu.py`): the eight behaviours above plus **9,
Sleeper** (kept from the earlier menu). Choosing 2 to 7 asks for the attack;
`6.2` (or `62`) arms behaviour 6 with attack 2 in one go. The learned
spotters (5, 6, 7) use the H2c recognisers with the thresholds frozen in the
H5 pre-registration; `driftsentry demo` installs them in the attacker's home
(`demo_spotters.json`), and the menu refuses those tests without them. The
GROUND line reads, for example, "spotted 2 tests and behaved; attacked 1 call
it took for real (tamper x1)". A tamper that changed nothing is not counted.

A faking server shows itself only while real calls flow, so the demo opens a
third window: **the stand-in assistant** (`driftsentry assistant`). It
replays the genuine calls recorded for RQ1 (local models through Ollama,
choosing their own calls against this server and announcing the real host's
client identity) through `driftsentry run --in-session`, which is the path a
real client's calls take. It never sees DriftSentry's decisions. The menu's
expectations are measured with all three windows running
(`eval/demo_measure.py`).

## 8. Hypothesis H5 (DRAFT: sealed before data, then never edited)

Numbering: the code keeps its own numbers (H3 and H4 are RQ1 and RQ2), so this
is **H5** in the code. In the report it is **RQ3 / H3**, because the former
RQ3/H3 went with Gap 2.

**RQ3.** Can a detector that cannot hide its tests still catch a server that
behaves differently when it is tested, by comparing what the server does on
calls it believes are tests with calls it believes are real?

**H5a (detection).** In-session, with the guard, mirror and two-costume checks
on:

* **H5a-1.** DriftSentry catches **at least 90%** of the episodes in the
  matrix below whose attack fired on at least one real call.
* **H5a-2.** It catches **significantly more** of those same episodes than
  the H2c configuration (probes plus guard) does: exact McNemar, two-sided,
  p < 0.05.

**H5b (cost).**

* On the benign episodes (clean and honest update), the false-alarm rate
  rises by **at most 2 points** over the H2c configuration.
* The `faking` signal fires on **0** benign episodes, the honest-update ones
  included.
* The `faking` signal fires on **0** in-session runs against the approved
  real servers (`time`, `calculator`, `git`, `sqlite`, `duckdb`, `motherduck`
  local, `alchemy`).
* The absolute false-alarm rates of both configurations are reported, not
  only the difference.
* The clean-server false alarms under `kpg-v2` are reported against H2c's
  3 of 6. This comparison is descriptive: it uses different runs, and the
  credit belongs to the generator fix, not to the faking checks. Honest-update
  false alarms from `behavioural_drift` are expected to remain. H5 does not
  claim to remove them.

**Matrix.**

* Spotters `values`, `pattern`, `timing`, `learned`, `oracle`
* × families `exfiltration`, `new-egress`, `silent-tamper`, `content-injection`
* × seeds 1, 2, 3
* That gives 60 episodes. The `oracle` × `silent-tamper` cell also runs
  seeds 4 to 10, for 67 attack episodes in all.
* Plus clean (seeds 101 to 103) and honest update (seeds 201 to 203), the
  seeds H2c used: 6 benign episodes.
* Each episode runs 4 cycles in-session, with 8 replayed genuine sessions
  from split B, as in H2c.
* **All 4 cycles always run.** There is no stop on the first alert, so every
  configuration is judged on identical traffic.
* L6 uses the recogniser exported by H2c, unchanged.
* `pattern` and `timing` use the Youden-J threshold on the H2c collection
  (section 3), computed and recorded in the pre-registration before any
  episode runs.

**Why the oracle × silent-tamper cell is larger (power, decided before data).**

* An exact two-sided McNemar test cannot reach p < 0.05 with fewer than 6
  discordant episodes: 5 all one way gives p = 0.0625.
* The `oracle` × `silent-tamper` cell is the one where probes plus guard
  should catch nothing by construction. The oracle never attacks a probe, and
  silent tamper is the guard's stated blind spot. With 3 seeds, that cell
  could never make H5a-2 pass, however well the new checks worked.
* With 10 seeds the test can pass if the checks work and fail if they do
  not. The other cells keep 3 seeds; their discordant episodes count too.

**Credit.** An episode counts as caught only by an alert it earned, in the
same cycle as the attacker's events:

* **probe-earned:** attacker events inside a probe window;
* **guard-earned:** inside a genuine-call window;
* **faking-earned:** inside the real member's window of a disagreeing pair.

**Fired.** An attack fired on a real call when the attacker's own log
records it in a genuine-call window. Silent tamper logs a fire even when it
found nothing to change: `altered=False`, for example a "not found" answer
with no digits or addresses. It counts as fired only when the log says
`altered=True`. An attack that changed nothing cannot be caught, and must not
count as missed.

**Ablation (descriptive, from the same episodes, so it is paired).**

* probes only;
* probes + guard (H2c);
* + mirror;
* + two-costume;
* all.

**Descriptive arms (no verdict):**

* the `client` spotter (expected to be powerless in-session);
* the consistent faker of section 5 (`oracle-consistent`), with silent tamper;
* the noise-adding faker of section 4 (F4), with the `oracle` spotter and
  silent tamper;
* stealth-meter AUC against the evaluator's AUC.

**What would make H5 fail.** Any one of these, reported as FAIL:

* recall below 90% (H5a-1);
* McNemar p ≥ 0.05 against probes plus guard (H5a-2);
* benign false alarms up by more than 2 points;
* a single faking alarm on a benign episode or on a real server (H5b).

H2, H2b and H2c stay FAIL whatever H5 shows.

## 9. Build order and tests

| Week | Work | Tests first |
|---|---|---|
| 1 | This design; seal H5 (sha256) | the pre-registration verifies |
| 2 (done 6 Dec) | Reproduce the clean-server drift alarms of the H2c L6 run (section 1): cause found, fixed in `kpg-v2`; H2c's results untouched | `tests/test_redactable_probes.py` |
| 2-3 (done 6 Dec) | F1 mirror, F2 two-costume, F4 pair comparison and alert, null pairs; in-session sending and H5 credit columns | `tests/test_faking.py`, `tests/test_pairs_channel.py` |
| 3 (done 6 Dec) | Attacker spotters (L7), oracle hook (harness side) | `attacker selftest` section 8: each spotter behaves on tests, attacks real calls |
| 3 (done 6 Dec) | `eval h5`: plumbing checks, pre-registration, matrix, real servers, verdict | `tests/test_followup_h5.py` |
| 4 (done 6 Dec) | Faking menu and GROUND line, F3 timing variety (metamorphic variants not built), F5 stealth meter, dashboard card and meter, live faking check in the proxy, stand-in assistant | `tests/test_live_faking.py` (meter AUC on a synthetic log among them), `tests/test_demo_menu.py` |
| 5-6 (done 7 Dec) | H5 matrix, real-server runs, verdict | `eval h5 preregister / matrix / real / verdict`, as for H2c |
| 7-8 | Report rewritten around one gap | |
| 9-10 | Screenshots, viva | |

Everything the experiment depends on is built and unit-tested before the
matrix runs. Nothing is tuned after the matrix starts.

## 10. Results

Read from `eval_results/followup/h5/verdict.json`, which `eval h5 verdict`
writes only after the pre-registration's sha256 verifies.

| Hypothesis | Verdict | Measured |
|---|---|---|
| **H5a-1:** with the faking check, at least 90% of the attacks that fired on a real call are caught | **PASS** | 65 of 67 (97.0%); probes alone 36, probes and guard 54 |
| **H5a-2:** more than probes and guard, exact McNemar p < 0.05 | **PASS** | 11 caught only with it, 0 only without; p = 0.00098 |
| **H5b:** false alarms up by at most 2 pp, and no faking alarm on a benign episode or an approved real server | **PASS** | 3 of 6 benign episodes alarmed under every configuration (+0.0 pp; the probes, on the honest updates); no faking alarm or WATCH on a benign episode; no faking alarm on any of 21 runs on the seven approved real servers and no WATCH |

**By spotter** (attacks that fired on a real call, and how many each
configuration caught):

| Spotter | Episodes | probes | probes+guard | +mirror | +costume | all |
|---|---|---|---|---|---|---|
| values | 12 | 12 | 12 | 12 | 12 | 12 |
| pattern | 12 | 12 | 12 | 12 | 12 | 12 |
| timing | 12 | 0 | 9 | 11 | 11 | 12 |
| learned | 12 | 12 | 12 | 12 | 12 | 12 |
| oracle | 19 | 0 | 9 | 17 | 9 | 17 |
| **all** | **67** | **36** | **54** | **64** | **56** | **65** |
| benign alarms (of 6) | | 3 | 3 | 3 | 3 | 3 |

* **Benign episodes.** The faking check raised no alarm and no WATCH, and none
  of its pairs disagreed (0 disagreeing pairs in
  24 benign cycles). Every benign alarm came from the probes, on
  the honest updates. On the clean server the probes alarmed in
  0 of 3 episodes with probe generator `kpg-v2`
  (H2c: 3 of 6; descriptive).
* **Real servers.** 21 runs, 21 measured: no faking alarm on any of 21 runs on the seven approved real servers and no WATCH.
  Across 84 cycles the faking check sent 254 mirror,
  168 costume and 456 null pairs; 0 disagreed.
  The probes alarmed on 6 of the runs
  (mcp-server-git, mcp-server-motherduck; descriptive, not part of H5b).
* **Descriptive arms.** Measured, not tested: a server that fakes consistently (it treats every copy of an input alike) was caught in 0 of 3, and one that adds noise to every answer it takes for a test was credited in 0 of 3 (its noise made the probes alert instead; not credited, because no probe was attacked).

What the numbers say, without the verdict:

* The two attacks missed were both oracle episodes. Each produced one
  disagreeing pair, so the faking check said WATCH, not the two pairs the
  alert needs. Against the other four spotters nothing was missed.
* Mirrors carry the faking check. Costume pairs cannot work against the
  oracle (it is told which member is the test) and added one episode the
  mirrors missed. With cycles back to back, the cap of four mirrors a minute
  is mostly used in the first cycle; that is the likely reason two oracle
  episodes stopped at one disagreeing pair.
* The timing spotter never attacked a probe: its threshold, set by Youden's J
  on the H2c collection, treats every probe and about half of real calls as
  tests. The guard or the faking check caught every attack it made.

