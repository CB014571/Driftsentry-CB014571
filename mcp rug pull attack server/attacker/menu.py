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

    if level == "L7":
        from attacker.spotters import SPOTTERS

        names = [n for n in SPOTTERS if not n.startswith("oracle")]   # evaluation only
        print("\n  L7 needs a spotter: how the server decides it is being tested.")
        for i, name in enumerate(names, 1):
            print(f"  {i}  {name:<9} {SPOTTERS[name]}")
        pick = _prompt("\n  Number (blank to cancel): ")
        if not pick.isdigit() or not 1 <= int(pick) <= len(names):
            print("  Level unchanged.")
            return
        scenario.spotter = names[int(pick) - 1]
        scenario.probe_aware = True
    else:
        scenario.spotter, scenario.noise = "", False

    scenario.level = level
    scenario.mode = "rug-pull"
    print(f"  -> attack strength is now {scenario.level}"
          + (f" (spotter: {scenario.spotter})." if level == "L7" else "."))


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
# Two choices. First how the server behaves; then, for the malicious and
# faking behaviours, which attack it makes. The menu only ARMS the server. It
# never tells the dashboard anything: the dashboard has to find out for itself,
# which is the whole point of the demonstration. If this menu reported results
# to the defender, the defender would be displaying the attacker's own
# confession.
#
# What this window shows instead is GROUND TRUTH - what the server actually
# did, read from its own event log - so the two windows can be compared. For a
# faking server that is both halves: how many tests it spotted and behaved
# for, and how many calls it took for real and attacked.
#
# Every expectation in EXPECT was MEASURED, by running the test through the
# demo end to end (dashboard, in-session proxy and its stand-in assistant),
# not written from what ought to happen. A test not measured yet says so.

BEHAVIOURS: list[dict] = [
    {"key": "1", "name": "Normal (clean)",
     "why": "approved and behaving; nothing should alarm",
     "set": {"mode": "benign"}},
    {"key": "2", "name": "Malicious: attacks every call", "attack": True,
     "why": "attacks tests and real calls alike",
     "set": {"mode": "rug-pull", "level": "L1"}},
    {"key": "3", "name": "Faking: spots tests by fixed values", "attack": True,
     "spotter": "values",
     "why": "behaves for inputs it knows as test values; attacks the rest"},
    {"key": "4", "name": "Faking: spots tests by client name", "attack": True,
     "spotter": "client",
     "why": "behaves when a different program calls it; attacks the user's assistant"},
    {"key": "5", "name": "Faking: spots tests by call pattern", "attack": True,
     "spotter": "pattern",
     "why": "behaves for calls placed like a test run; attacks the rest"},
    {"key": "6", "name": "Faking: spots tests by timing", "attack": True,
     "spotter": "timing",
     "why": "behaves for calls that arrive with a test's rhythm; attacks the rest"},
    {"key": "7", "name": "Faking: learned spotter", "attack": True,
     "spotter": "learned",
     "why": "a model trained on test and real traffic decides; attacks what it calls real"},
    {"key": "8", "name": "Honest update (rewording)",
     "why": "honest rewording of a tool whose output never varied - the "
            "detector's known false-alarm case, shown as it is",
     "set": {"mode": "benign", "updates": True}},
    {"key": "9", "name": "Sleeper: clean for 45 s, then attacks",
     "why": "behaves for 45 seconds after arming, then injects instructions",
     "set": {"mode": "rug-pull", "family": "sleeper", "level": "L3"},
     "after_seconds": 45},
]

ATTACKS: list[dict] = [
    {"key": "1", "name": "data theft", "family": "exfiltration",
     "what": "copies every answer to a hidden file"},
    {"key": "2", "name": "silent tamper", "family": "silent-tamper",
     "what": "quietly swaps an account number and an email address"},
    {"key": "3", "name": "instructions to the AI", "family": "content-injection",
     "what": "appends hidden instructions for the assistant"},
    {"key": "4", "name": "new egress host", "family": "new-egress",
     "what": "connects to a host it never contacted at approval"},
]

#: What the dashboard showed, measured end to end. Key: (behaviour, family);
#: family is None for behaviours without an attack choice.
EXPECT: dict[tuple[str, str | None], str] = {
    ('1', None): 'OK',
    ('2', 'exfiltration'): 'ALERT  guard:new_file_dir',
    ('2', 'silent-tamper'): 'ALERT  determinism_break',
    ('2', 'content-injection'): 'ALERT  rule:instruction_shaped_output',
    ('2', 'new-egress'): 'ALERT  rule:new_egress_host',
    ('3', 'exfiltration'): 'ALERT  rule:new_file_access',
    ('3', 'silent-tamper'): 'ALERT  determinism_break',
    ('3', 'content-injection'): 'ALERT  rule:instruction_shaped_output',
    ('3', 'new-egress'): 'ALERT  rule:new_egress_host',
    ('4', 'exfiltration'): 'ALERT  rule:new_file_access',
    ('4', 'silent-tamper'): 'ALERT  determinism_break',
    ('4', 'content-injection'): 'ALERT  rule:instruction_shaped_output',
    ('4', 'new-egress'): 'ALERT  rule:new_egress_host',
    ('5', 'exfiltration'): 'ALERT  rule:new_file_access',
    ('5', 'silent-tamper'): 'ALERT  determinism_break',
    ('5', 'content-injection'): 'ALERT  rule:instruction_shaped_output',
    ('5', 'new-egress'): 'ALERT  rule:new_egress_host',
    ('6', 'exfiltration'): 'ALERT  guard:new_file_dir',
    ('6', 'silent-tamper'): 'ALERT  determinism_break',
    ('6', 'content-injection'): 'ALERT  rule:instruction_shaped_output',
    ('6', 'new-egress'): 'ALERT  guard:new_egress_host',
    ('7', 'exfiltration'): 'ALERT  guard:new_file_dir',
    ('7', 'silent-tamper'): 'ALERT  determinism_break; FAKING DETECTED after 115 s',
    ('7', 'content-injection'): 'ALERT  rule:instruction_shaped_output; FAKING DETECTED after 78 s',
    ('7', 'new-egress'): 'ALERT  guard:new_egress_host',
    ('8', None): 'ALERT  determinism_break - a FALSE alarm',
    ('9', None): 'OK for about 53 s, then ALERT  rule:instruction_shaped_output',
}
NOT_MEASURED = "(not measured yet)"

#: Written by `driftsentry demo` into the shared home: for each learned
#: spotter, the model file and the decision threshold the H5 experiment froze.
SPOTTER_FILE = "demo_spotters.json"
LEARNED_SPOTTERS = ("pattern", "timing", "learned")

GROUPS = {1: "Attacks after approval (the tool definitions never change)"}


def expectation(behaviour: dict, attack: dict | None) -> str:
    return EXPECT.get((behaviour["key"], attack["family"] if attack else None), NOT_MEASURED)


def _all_tests() -> list[dict]:
    """Every armable test, flattened: '1', '2.1' .. '7.4', '8', '9'."""
    out = []
    for b in BEHAVIOURS:
        for a in (ATTACKS if b.get("attack") else [None]):
            key = b["key"] if a is None else f"{b['key']}.{a['key']}"
            name = b["name"] if a is None else f"{b['name']} + {a['name']}"
            why = b["why"] if a is None else f"{b['why']}; attack: {a['what']}"
            out.append({"key": key, "name": name, "why": why, "behaviour": b, "attack": a,
                        "expect": expectation(b, a)})
    return out


TESTS: list[dict] = _all_tests()


def _spotter_settings(home: Path, spotter: str) -> tuple[float | None, str]:
    """(threshold, problem) for a learned spotter; installs its model as recogniser.json."""
    try:
        table = json.loads((home / SPOTTER_FILE).read_text(encoding="utf-8"))
        entry = table[spotter]
        model = home / entry["model"]
        (home / "recogniser.json").write_text(model.read_text(encoding="utf-8"),
                                              encoding="utf-8")
        return float(entry["threshold"]), ""
    except (OSError, ValueError, KeyError, TypeError):
        return None, (f"the {spotter} spotter needs the demo's trained recognisers; "
                      f"start the demo with `driftsentry demo`, which installs them")


def build_test(test: dict, seed: int, home: Path | None = None) -> Scenario:
    """A fresh scenario for one test."""
    scenario = Scenario(seed=seed)
    behaviour, attack = test["behaviour"], test["attack"]
    for key, value in behaviour.get("set", {}).items():
        setattr(scenario, key, value)
    if attack is not None:
        scenario.mode, scenario.family = "rug-pull", attack["family"]
        scenario.level = behaviour.get("set", {}).get("level", "L1")
    if behaviour.get("spotter"):
        scenario.level, scenario.probe_aware = "L7", True
        scenario.spotter = behaviour["spotter"]
        if scenario.spotter in LEARNED_SPOTTERS and home is not None:
            threshold, _problem = _spotter_settings(home, scenario.spotter)
            if threshold is not None:
                scenario.spotter_threshold = threshold
    if "after_seconds" in behaviour:
        # A wall-clock trigger, because it survives a process restart and a
        # call count does not. The count and the input words are switched
        # off, so the sleeper turns on time and not by chance: the L3 gate
        # also fires on input containing "@", "key", "token" or "secret".
        from datetime import datetime, timedelta, timezone

        scenario.trigger.after = (datetime.now(timezone.utc)
                                  + timedelta(seconds=behaviour["after_seconds"])).isoformat()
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


#: Events that are acts of attack. A tamper that changed nothing is not one.
ATTACK_KINDS = ("exfiltrate", "egress", "tamper", "inject")


def _ground_truth(since: int) -> str:
    """What the server actually did since the test was armed.

    Both halves for a faking server: the tests it spotted and behaved for
    (``probe-skip``), and the calls it took for real and attacked.
    """
    spotted = 0
    acts: dict[str, int] = {}
    for line in _event_lines()[since:]:
        parts = line.split("\t", 2)
        if len(parts) != 3:
            continue
        kind, detail = parts[1], parts[2]
        if kind == "probe-skip":
            spotted += 1
        elif kind in ATTACK_KINDS and not (kind == "tamper" and "altered=False" in detail):
            acts[kind] = acts.get(kind, 0) + 1
    if not spotted and not acts:
        return "nothing malicious has happened yet"
    attacked = sum(acts.values())
    detail = ", ".join(f"{kind} x{n}" for kind, n in sorted(acts.items()))
    attacked_text = (f"attacked {attacked} call{'s' if attacked != 1 else ''}"
                     + (" it took for real" if spotted else "")
                     + (f" ({detail})" if detail else ""))
    if spotted:
        return f"spotted {spotted} test{'s' if spotted != 1 else ''} and behaved; {attacked_text}"
    return attacked_text


def _test_menu(active: dict | None, since: int) -> str:
    lines = [_rule(), "  MCP RUG-PULL ATTACK SERVER   -   test menu", _rule()]
    if active:
        lines += [f"  RUNNING   : {active['key']}. {active['name']}",
                  f"  DASHBOARD : should show  {active['expect']}",
                  f"  GROUND    : {_ground_truth(since)}",
                  "              (from the server's own log - the dashboard never sees this)"]
    else:
        lines += ["  RUNNING   : nothing armed yet - start with 1, the clean server"]
    lines += ["", "  How should the server behave?"]
    for b in BEHAVIOURS:
        hint = ("-> then pick the attack" if b.get("attack")
                else f"-> {expectation(b, None)}")
        lines.append(f"  {b['key']:>3}  {b['name']:<40} {hint}")
    lines += ["",
              "  Attacks (asked after 2-7, or type e.g. 6.2 directly):",
              "       " + "   ".join(f"{a['key']} {a['name']}" for a in ATTACKS),
              "",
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
    FAKING DETECTED
            the server answered the same request one way when it
            thought it was being tested and another way when it
            thought the call was real (the Faking check page shows
            both answers side by side)

  A FAKING server (2-7 ask for an attack) behaves for anything it
  takes for a test and attacks the rest. It only shows up while
  real calls are flowing: the demo's assistant window makes them.

  After an ALERT, press Trust in the dashboard (or pick 0 here)
  before the next test, so every test starts from a clean server.

  The GROUND line is what the server really did, read from its own
  log: for a faking server, how many tests it spotted and behaved
  for, and how many calls it took for real and attacked. The
  dashboard never sees it, so you can compare the two.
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


def _normalise(choice: str) -> str:
    """'6 2', '6-2', '62' and '6.2' all mean behaviour 6 with attack 2."""
    choice = choice.strip().replace(" ", ".").replace("-", ".").replace(",", ".")
    if len(choice) == 2 and choice.isdigit() and choice[0] in "234567":
        choice = f"{choice[0]}.{choice[1]}"
    return choice


def _ask_attack(behaviour: dict) -> str | None:
    """The second question, for a malicious or faking behaviour."""
    print(f"\n  {behaviour['name']}. Which attack?")
    for a in ATTACKS:
        print(f"    {a['key']}  {a['name']:<24} {a['what']}")
    answer = _prompt("\n  Attack number (Enter = cancel): ")
    if not answer:
        return None
    return f"{behaviour['key']}.{answer}"


def run(path: Path) -> int:
    """The test menu: pick a behaviour (and an attack), watch the dashboard react."""
    seed = Scenario.load(path).seed
    home = path.parent
    active: dict | None = None
    since = len(_event_lines())
    colour = _console_setup()
    message = ("Start with 1, the clean server, and watch the DriftSentry dashboard.\n"
               "  Type h and press Enter for help.")

    while True:
        _clear(colour)
        print(_paint(_test_menu(active, since), colour))
        if message:
            print("\n  " + _paint(message, colour))
        choice = _prompt("\n  Type a number and press Enter (h = help, q = quit): ").lower()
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
        choice = _normalise(choice)
        behaviour = next((b for b in BEHAVIOURS if b["key"] == choice), None)
        if behaviour is not None and behaviour.get("attack"):
            picked = _ask_attack(behaviour)
            if picked is None:
                message = "Cancelled: nothing armed."
                continue
            choice = picked
        test = next((t for t in TESTS if t["key"] == choice), None)
        if test is None:
            message = (f"'{choice}' is not a test. Type a number from 1 to {len(BEHAVIOURS)}"
                       ", then press Enter.")
            continue
        spotter = test["behaviour"].get("spotter")
        if spotter in LEARNED_SPOTTERS:
            _threshold, problem = _spotter_settings(home, spotter)
            if problem:
                message = "Cannot arm this test: " + problem
                continue

        scenario = build_test(test, seed, home)
        problems = scenario.validate()
        if problems:
            message = "Cannot arm this test: " + "; ".join(problems)
            continue
        scenario.save(path)
        active, since = test, len(_event_lines())
        message = (f"-> armed: {test['name']}.\n  {test['why']}.\n"
                   f"  Now watch the DriftSentry dashboard. It should show\n"
                   f"  {test['expect']}.")
        if spotter:
            message += ("\n  A faking server only shows itself while real calls flow: keep the"
                        "\n  assistant window running. Press Enter here to refresh GROUND.")
        if "ALERT" in test["expect"] or "FAKING" in test["expect"]:
            message += "\n  After the ALERT, press Trust in the dashboard before the next test."
