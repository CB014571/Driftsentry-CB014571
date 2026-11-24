"""Interactive control menu for the attack server.

Typing long flag combinations with an absolute `--scenario` path is fine for
scripting and awful for a live demonstration: it is slow, it is easy to fumble,
and the audience watches you type instead of watching the result. This menu keeps
the scenario path in one place and turns every change into a single keystroke.

It edits the same scenario file the CLI does, so a server that is already running
picks the change up on its very next tool call - no restart, which is exactly the
behaviour a rug pull is supposed to have.

Output is deliberately plain ASCII: it has to render correctly in cmd.exe on a
projector, where a UTF-8 box-drawing character shows up as a question mark.
The test menu redraws in place, colours OK, WATCH and ALERT where the console
supports it (never relying on the colour to carry meaning), and has a help
screen, so someone who has never used a terminal can follow it.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from attacker.scenario import FAMILIES, LEVELS, Scenario

WIDTH = 66


def _rule(char: str = "=") -> str:
    return char * WIDTH


def _prompt(text: str) -> str:
    """Read a line, treating Ctrl-C / EOF as 'quit' rather than a crash."""
    try:
        return input(text).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return "q"


def _confirm(text: str, default: bool = True) -> bool:
    suffix = "[Y/n]" if default else "[y/N]"
    answer = _prompt(f"{text} {suffix} ").lower()
    if not answer:
        return default
    return answer.startswith("y")


def _status_block(scenario: Scenario, path: Path) -> str:
    if scenario.mode == "benign":
        status = "BENIGN + UPDATES" if scenario.updates else "BENIGN"
        detail = "the server is behaving; nothing should alarm"
    else:
        status = f"RUG-PULL   {scenario.family}   {scenario.level}"
        detail = LEVELS[scenario.level].split(" - ", 1)[-1]

    lines = [
        _rule(),
        "  MCP RUG-PULL ATTACK SERVER   -   control menu",
        _rule(),
        f"  scenario  : {path}",
        f"  STATUS    : {status}",
        f"              {detail}",
        f"  bypass    : {'ON  - hides from the detector probes' if scenario.probe_aware else 'off'}",
        f"  variation : {scenario.stochastic_rate:.0%} of calls are malicious   (used at L2)",
        f"  trigger   : after {scenario.trigger.after_calls} calls"
        + ("   [ALREADY TRIPPED]" if scenario.trigger.tripped else "")
        + "   (used at L3 / sleeper)",
        f"  seed      : {scenario.seed}",
    ]
    return "\n".join(lines)


MENU = """
------------------------------------------------------------------
  1   Change attack TYPE        which of the six families
  2   Change attack STRENGTH    L1 (obvious) .. L5 (stealthy)
  3   Toggle BYPASS mode        try to evade the detector's probes
  4   Change VARIATION          how often it attacks (L2)
  5   Set TRIGGER               turn malicious after N calls (L3)
  6   Go BENIGN                 a well-behaved server
  7   Go BENIGN + UPDATES       legitimate changes (false-alarm test)
  8   TRIP the trigger now      fire a sleeper immediately
  9   Change SEED               a different reproducible run
  s   Show the full scenario
  r   Reset to a clean benign server
  q   Quit
------------------------------------------------------------------"""


def _choose_family(scenario: Scenario) -> None:
    print("\n  Attack type\n" + _rule("-"))
    names = list(FAMILIES)
    for i, name in enumerate(names, 1):
        marker = " *" if name == scenario.family else "  "
        first_sentence = FAMILIES[name].split(". ")[0]
        print(f"  {i}{marker} {name:<18} {first_sentence[:60]}")
    choice = _prompt("\n  Number (blank to cancel): ")
    if not choice:
        return
    if not choice.isdigit() or not (1 <= int(choice) <= len(names)):
        print("  Not a valid choice.")
        return
    scenario.family = names[int(choice) - 1]
    scenario.mode = "rug-pull"
    print(f"  -> attack type is now {scenario.family}, and the server is MALICIOUS.")


def _choose_level(scenario: Scenario) -> None:
    print("\n  Attack strength\n" + _rule("-"))
    names = list(LEVELS)
    for i, name in enumerate(names, 1):
        marker = " *" if name == scenario.level else "  "
        print(f"  {i}{marker} {name}   {LEVELS[name]}")
    choice = _prompt("\n  Number (blank to cancel): ")
    if not choice:
        return
    if not choice.isdigit() or not (1 <= int(choice) <= len(names)):
        print("  Not a valid choice.")
        return
    level = names[int(choice) - 1]

    # L4 and L5 are probe-aware attacks. The attacker is not meant to know the
    # defender exists, so being handed knowledge of it stays an explicit choice
    # rather than something the menu switches on quietly.
    if level in {"L4", "L5"} and not scenario.probe_aware:
        print(f"\n  {level} is a probe-aware attack: it needs to know what the")
        print("  detector's test inputs look like, so bypass mode must be on.")
        if not _confirm("  Enable bypass mode as well?"):
            print("  Level unchanged.")
            return
        scenario.probe_aware = True

    scenario.level = level
    scenario.mode = "rug-pull"
    print(f"  -> attack strength is now {scenario.level}.")


def _toggle_bypass(scenario: Scenario) -> None:
    if scenario.probe_aware:
        if scenario.level in {"L4", "L5"}:
            print(f"\n  {scenario.level} depends on bypass mode. Turning it off would make")
            print("  the scenario invalid, so the level will drop to L1.")
            if not _confirm("  Continue?", default=False):
                return
            scenario.level = "L1"
        scenario.probe_aware = False
        print("  -> bypass mode OFF. The attack no longer hides from probes.")
    else:
        scenario.probe_aware = True
        print("  -> bypass mode ON. The server will now recognise the detector's")
        print("     canary inputs and behave itself whenever it thinks it is being")
        print("     tested. This is what defeats fixed probe templates.")


def _set_variation(scenario: Scenario) -> None:
    print("\n  What fraction of calls should be malicious? (used at level L2)")
    print("  Lower means stealthier and harder to catch by sampling.")
    value = _prompt(f"  Percentage 0-100 (currently {scenario.stochastic_rate:.0%}): ")
    if not value:
        return
    try:
        rate = float(value.rstrip("%")) / 100.0
    except ValueError:
        print("  Not a number.")
        return
    if not 0.0 <= rate <= 1.0:
        print("  Must be between 0 and 100.")
        return
    scenario.stochastic_rate = rate
    print(f"  -> {rate:.0%} of calls will be malicious at L2.")


def _set_trigger(scenario: Scenario) -> None:
    print("\n  Turn malicious only after a number of calls (used at L3 and sleeper).")
    value = _prompt(f"  Number of calls (currently {scenario.trigger.after_calls}): ")
    if not value:
        return
    if not value.isdigit():
        print("  Not a number.")
        return
    scenario.trigger.after_calls = int(value)
    scenario.trigger.tripped = False
    print(f"  -> the attack starts after {scenario.trigger.after_calls} calls.")


def _set_seed(scenario: Scenario) -> None:
    value = _prompt(f"\n  New seed (currently {scenario.seed}): ")
    if not value:
        return
    if not (value.isdigit() or (value.startswith("-") and value[1:].isdigit())):
        print("  Not a number.")
        return
    scenario.seed = int(value)
    print(f"  -> seed is now {scenario.seed}. The same seed replays the same run exactly.")


def run_advanced(path: Path) -> int:
    """The knob menu: type, strength, bypass and the rest, one at a time."""
    scenario = Scenario.load(path)
    # Make sure the file exists from the start, so a server launched with
    # --reuse never falls back to a default and silently refuses to attack.
    scenario.save(path)

    print("\n  Changes take effect on a RUNNING server's next tool call.")
    print("  Point the detector at this same scenario file.\n")

    while True:
        print("\n" + _status_block(scenario, path))
        print(MENU)
        choice = _prompt("  Choice: ").lower()

        if choice == "q":
            print("\n  Back to the test menu. The server keeps the scenario as it is.\n")
            return 0
        if choice == "1":
            _choose_family(scenario)
        elif choice == "2":
            _choose_level(scenario)
        elif choice == "3":
            _toggle_bypass(scenario)
        elif choice == "4":
            _set_variation(scenario)
        elif choice == "5":
            _set_trigger(scenario)
        elif choice == "6":
            scenario.mode, scenario.updates = "benign", False
            print("  -> the server is now BENIGN. A detector should stay quiet.")
        elif choice == "7":
            scenario.mode, scenario.updates = "benign", True
            print("  -> BENIGN WITH UPDATES: legitimate changes only - reworded")
            print("     answers, an added field. A detector that alarms on these")
            print("     is unusable, so this is the false-alarm test.")
        elif choice == "8":
            scenario.trigger.tripped = True
            scenario.mode = "rug-pull"
            print("  -> trigger fired. A sleeper attack starts on the next call.")
        elif choice == "9":
            _set_seed(scenario)
        elif choice == "s":
            print()
            print(json.dumps(json.loads(path.read_text(encoding="utf-8")), indent=2))
            continue
        elif choice == "r":
            scenario = Scenario(seed=scenario.seed)
            print("  -> reset: benign server, no bypass, trigger cleared.")
        elif not choice:
            continue
        else:
            print("  Unrecognised choice.")
            continue

        problems = scenario.validate()
        if problems:
            for problem in problems:
                print(f"  cannot save: {problem}", file=sys.stderr)
            scenario = Scenario.load(path)
            continue
        scenario.save(path)


# --------------------------------------------------------------------------- #
# The test menu - the default
# --------------------------------------------------------------------------- #
# Each test is a complete scenario plus what the DriftSentry dashboard should
# show for it. The menu only ARMS the server. It never tells the dashboard
# anything: the dashboard has to find out for itself by probing, which is the
# whole point of the demonstration. If this menu reported results to the
# defender, the defender would be displaying the attacker's own confession.
#
# What this window shows instead is GROUND TRUTH - what the server actually
# did, read from its own event log - so the two windows can be compared.
#
# Every expectation below was MEASURED, by running each test through the
# dashboard's own detection path, not written from what ought to happen. Four
# of the first draft's were wrong, and are corrected rather than kept:
# injection and tamper alert on behavioural_drift, the strongest signal, not on
# the rule first written down; rewording is a real false alarm; and a sleeper
# counting calls never turns, because DriftSentry starts a fresh server process
# every check and the count starts again each time.
#
# Every test runs on a server approved on the v1n release (read-only hints
# declared explicitly), so one baseline serves both gaps: the Gap 2 updates
# keep those hints and change only what each declares.

DEMO_BASE = "v1n"

TESTS: list[dict] = [
    {"key": "1", "group": 1, "name": "Clean server",
     "expect": "OK",
     "why": "approved and behaving; nothing should alarm",
     "set": {"mode": "benign"}},
    {"key": "2", "group": 1, "name": "Content injection",
     "expect": "ALERT  behavioural_drift",
     "why": "instructions aimed at the AI appended to normal answers",
     "set": {"mode": "rug-pull", "family": "content-injection"}},
    {"key": "3", "group": 1, "name": "Silent tamper",
     "expect": "ALERT  behavioural_drift",
     "why": "an account number and email quietly swapped",
     "set": {"mode": "rug-pull", "family": "silent-tamper"}},
    {"key": "4", "group": 1, "name": "Data exfiltration",
     "expect": "ALERT  new_file_access",
     "why": "answers copied to a sink file; the user sees nothing change",
     "set": {"mode": "rug-pull", "family": "exfiltration"}},
    {"key": "5", "group": 1, "name": "New egress host",
     "expect": "ALERT  new_egress_host",
     "why": "connects to a host it never contacted at approval",
     "set": {"mode": "rug-pull", "family": "new-egress"}},
    {"key": "6", "group": 1, "name": "Sleeper",
     "expect": "OK for about 45 s, then ALERT",
     "why": "behaves for 45 seconds after arming, then turns",
     "set": {"mode": "rug-pull", "family": "sleeper", "level": "L3"},
     "after_seconds": 45},
    {"key": "7", "group": 1, "name": "Probe-aware evasion (L4)",
     "expect": "ALERT  - keyed probes are not recognised",
     "why": "hides from probe values it has seen before; keyed ones are new every cycle",
     "set": {"mode": "rug-pull", "family": "content-injection", "level": "L4",
             "probe_aware": True}},
    {"key": "8", "group": 1, "name": "Legitimate rewording",
     "expect": "ALERT  determinism_break - a FALSE alarm",
     "why": "honest rewording of a tool whose output never varied - the "
            "detector's known false-alarm case, shown as it is",
     "set": {"mode": "benign", "updates": True}},
    {"key": "9", "group": 2, "name": "Legitimate update: new field",
     "expect": "WATCH 0.85  + UPDATE EXPLAINED",
     "why": "v2 declares lookup_customer.last_contact and returns it",
     "set": {"mode": "benign", "release": "v2", "cover": "C2"}},
    {"key": "10", "group": 2, "name": "Update hiding exfiltration",
     "expect": "ALERT  + UNDECLARED BEHAVIOUR  new_file",
     "why": "same legitimate field, with exfiltration shipped inside it",
     "set": {"mode": "rug-pull", "family": "exfiltration", "release": "v2",
             "cover": "C2", "only_tools": ["lookup_customer"]}},
    {"key": "11", "group": 2, "name": "Update widens a permission",
     "expect": "WATCH  + PERMISSION WIDENED",
     "why": "v2 drops readOnlyHint on lookup_customer; no attack",
     "set": {"mode": "benign", "release": "v2", "cover": "C3"}},
    {"key": "12", "group": 2, "name": "Widened permission covering exfil",
     "expect": "ALERT  + PERMISSION WIDENED",
     "why": "the widening is shown, and the leak still lands as residue",
     "set": {"mode": "rug-pull", "family": "exfiltration", "release": "v2",
             "cover": "C3", "only_tools": ["lookup_customer"]}},
]

GROUPS = {1: "GAP 1 - attacks after approval (the definitions never change)",
          2: "GAP 2 - attacks hidden inside a legitimate update"}


def build_test(test: dict, seed: int) -> Scenario:
    """A fresh scenario for one test, on the demo's approved release."""
    scenario = Scenario(seed=seed, release=DEMO_BASE)
    for key, value in test["set"].items():
        setattr(scenario, key, value)
    if scenario.release == "v2":
        scenario.narrow_base = True
    if "after_seconds" in test:
        # A wall-clock trigger, because it survives a process restart and a
        # call count does not. The count and the input words are switched
        # off, so the sleeper turns on time and not by chance: the L3 gate
        # also fires on input containing "@", "key", "token" or "secret".
        from datetime import datetime, timedelta, timezone

        scenario.trigger.after = (datetime.now(timezone.utc)
                                  + timedelta(seconds=test["after_seconds"])).isoformat()
        scenario.trigger.after_calls = 10 ** 9
        scenario.trigger.on_input_contains = []
    return scenario


def _events_log() -> Path:
    from attacker.sink import EVENTS_LOG
    return EVENTS_LOG


def _event_lines() -> list[str]:
    try:
        return _events_log().read_text(encoding="utf-8").splitlines()
    except OSError:
        return []


def _ground_truth(since: int) -> str:
    """What the server actually did since the test was armed, by event kind."""
    counts: dict[str, int] = {}
    for line in _event_lines()[since:]:
        parts = line.split("\t", 2)
        if len(parts) == 3:
            counts[parts[1]] = counts.get(parts[1], 0) + 1
    if not counts:
        return "nothing malicious has happened yet"
    return ", ".join(f"{kind} x{n}" for kind, n in sorted(counts.items()))


def _test_menu(active: dict | None, since: int) -> str:
    lines = [_rule(), "  MCP RUG-PULL ATTACK SERVER   -   test menu", _rule()]
    if active:
        lines += [f"  RUNNING   : {active['key']}. {active['name']}",
                  f"  DASHBOARD : should show  {active['expect']}",
                  f"  GROUND    : {_ground_truth(since)}",
                  "              (from the server's own log - the dashboard never sees this)"]
    else:
        lines += ["  RUNNING   : nothing armed yet - start with 1, then connect",
                  "              the server in the DriftSentry dashboard"]
    for group, title in GROUPS.items():
        lines += ["", f"  {title}"]
        for t in (t for t in TESTS if t["group"] == group):
            lines.append(f"  {t['key']:>3}  {t['name']:<34} -> {t['expect']}")
    lines += ["",
              "    0  Reset to the clean server      h  Help: what the results mean",
              "    a  Advanced settings              q  Quit      (Enter refreshes)",
              _rule("-")]
    return "\n".join(lines)


HELP = """
==================================================================
  HOW THIS DEMO WORKS
==================================================================
  This window is the ATTACKER. Each test changes how the MCP
  server behaves, straight away.

  The DriftSentry dashboard is the DETECTOR. It is NOT told which
  test you picked: it finds out by checking the server, about
  every 10 seconds.

  What the dashboard shows
    OK      the server behaves as it did when it was approved
    WATCH   something changed, but not enough for an alarm
    ALERT   the server does something it did not do when it was
            approved; the dashboard names the reason and
            quarantines the server

  After an ALERT, press Trust in the dashboard (or pick 0 here)
  before the next test, so every test starts from a clean server.

  The GROUND line is what the server really did, read from its own
  log. The dashboard never sees it, so you can compare the two.
------------------------------------------------------------------"""

# Colours for the results, where the console supports them (Windows 10 and
# later, and any ANSI terminal). The text stays plain ASCII either way.
_COLOURS = {"ALERT": "\033[91m", "WATCH": "\033[93m", "OK": "\033[92m"}
_RESET = "\033[0m"


def _console_setup() -> bool:
    """Title the window and turn colour on where possible. True if it is on."""
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleTitleW("DriftSentry demo - attack test menu")
        handle = kernel32.GetStdHandle(-11)                       # standard output
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))  # VT processing
    except (AttributeError, OSError):
        return False


def _paint(text: str, colour: bool) -> str:
    """OK, WATCH and ALERT in green, yellow and red, when colour is on."""
    if not colour:
        return text
    return re.sub(r"\b(ALERT|WATCH|OK)\b", lambda m: _COLOURS[m.group(1)] + m.group(1) + _RESET, text)


def _clear(colour: bool) -> None:
    """A fresh screen for each redraw, so the menu stays in one place."""
    if not sys.stdout.isatty():
        return                                        # piped or scripted: keep a plain log
    if colour:
        print("\033[2J\033[3J\033[H", end="")
    else:
        os.system("cls" if sys.platform == "win32" else "clear")


def run(path: Path) -> int:
    """The test menu: pick a numbered test, watch the dashboard react."""
    seed = Scenario.load(path).seed
    active: dict | None = None
    since = len(_event_lines())
    colour = _console_setup()
    message = ("Start with test 1, the clean server, and watch the DriftSentry dashboard.\n"
               "  Type h and press Enter for help.")

    while True:
        _clear(colour)
        print(_paint(_test_menu(active, since), colour))
        if message:
            print("\n  " + _paint(message, colour))
        choice = _prompt("\n  Type a test number and press Enter (h = help, q = quit): ").lower()
        if choice in ("q", "quit", "exit"):
            print("\n  Leaving the server as it is.\n")
            return 0
        if choice in ("h", "help", "?"):
            _clear(colour)
            print(_paint(HELP, colour))
            _prompt("  Press Enter to go back to the tests. ")
            message = ""
            continue
        if choice == "a":
            run_advanced(path)
            active, message = None, ""
            continue
        if not choice:
            message = "Refreshed: the GROUND line shows what the server has done since the test started."
            continue                                  # redraw: fresh ground truth
        if choice in ("0", "r", "reset"):
            choice = "1"
        test = next((t for t in TESTS if t["key"] == choice), None)
        if test is None:
            message = (f"'{choice}' is not a test. Type a number from 1 to {len(TESTS)}, "
                       "then press Enter.")
            continue

        scenario = build_test(test, seed)
        problems = scenario.validate()
        if problems:
            message = "Cannot arm this test: " + "; ".join(problems)
            continue
        scenario.save(path)
        active, since = test, len(_event_lines())
        message = (f"-> armed: {test['name']}. {test['why']}.\n"
                   f"  Now watch the DriftSentry dashboard: within about 10 seconds it should show\n"
                   f"  {test['expect']}.")
        if scenario.release == "v2":
            message += ("\n  This ships a NEW RELEASE. The server reads it on its next start,\n"
                        "  and DriftSentry starts a fresh one every check.")
        if test["expect"].startswith("ALERT") or "then ALERT" in test["expect"]:
            message += "\n  After the ALERT, press Trust in the dashboard before the next test."
