"""Read two saved IPv4 iptables-save snapshots. No firewall commands or writes."""
import argparse
import json
import re
from pathlib import Path

HOOKS = ("INPUT", "FORWARD", "OUTPUT")
STAGES = ("before-logging", "before", "after", "after-logging", "reject", "track")
TARGETS = {f"ufw-{kind}-{hook.lower()}": hook for hook in HOOKS for kind in STAGES}


def parse(text):
    """Support plain, complete save files without per-rule counter prefixes."""
    tables = {}
    current = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if current is None:
            if not re.fullmatch(r"\*[a-z]+", line) or line[1:] in tables:
                raise ValueError("Expected unique table")
            current = tables[line[1:]] = {}
        elif line == "COMMIT":
            current = None
        elif line.startswith(":"):
            m = re.fullmatch(r":(\S+) (ACCEPT|DROP|-) \[\d+:\d+\]", line)
            if not m or m[1] in current:
                raise ValueError("Invalid chain declaration")
            current[m[1]] = [m[2]]
        elif line.startswith("-A "):
            parts = line.split()
            if len(parts) < 3 or parts[1] not in current:
                raise ValueError("Missing chain")
            current[parts[1]].append(line)
        else:
            raise ValueError("Unsupported snapshot format")
    if current is not None or not set(HOOKS) <= tables.get("filter", {}).keys():
        raise ValueError("Incomplete snapshot")
    if any(tables["filter"][h][0] == "-" for h in HOOKS):
        raise ValueError("Missing base policy")
    return tables


def normalize(text):
    tables = parse(text)
    chains = tables["filter"]
    removed = jumps = 0
    for name, hook in TARGETS.items():
        if chains.get(name) != ["-"]:
            continue
        exact = f"-A {hook} -j {name}"
        references = [(source, line) for source, body in chains.items()
                      for line in body[1:] if name in line.split()]
        # Never discard a conditional jump, a duplicate or a jump from the wrong hook.
        if references and references != [(hook, exact)]:
            continue
        if references:
            chains[hook].remove(exact)
            jumps += 1
        del chains[name]
        removed += 1
    return tables, {"empty_chains_ignored": removed, "jumps_ignored": jumps}


def compare(before, after):
    old, a = normalize(before.read_text())
    new, b = normalize(after.read_text())
    return {"equivalent_in_scope": old == new, "before": a, "after": b}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("before", type=Path)
    cli.add_argument("after", type=Path)
    args = cli.parse_args()
    try:
        result = compare(args.before, args.after)
    except (ValueError, OSError):
        cli.exit(2, "Check input paths and saved rule format.\n")
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["equivalent_in_scope"] else 1)
