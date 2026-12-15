"""Count Suricata alerts from one offline run and check packet-index associations."""
import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


def key(row, stamp):
    t = datetime.fromisoformat(stamp)
    if t.tzinfo is None:
        raise ValueError("Timezone missing")
    return (t.astimezone(timezone.utc), row["proto"].upper(), row["src_ip"],
            str(row.get("src_port", "")), row["dest_ip"], str(row.get("dest_port", "")))


def audit(eve, frames):
    index = defaultdict(set)
    numbered = set()
    with frames.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter="\t")
        if reader.fieldnames != "frame utc proto src_ip src_port dest_ip dest_port".split():
            raise ValueError("Unexpected frame index schema")
        for row in reader:
            frame = int(row["frame"])
            if frame <= 0 or frame in numbered or None in row or None in row.values():
                raise ValueError("Invalid packet index row")
            numbered.add(frame)
            index[key(row, row["utc"])].add(frame)
    if not numbered:
        raise ValueError("Empty packet index")

    matches, sids = Counter(), Counter()
    fingerprints = set()
    total = 0
    with eve.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            event = json.loads(line)
            total += 1
            if event["event_type"] != "alert":
                continue
            sid = event["alert"]["signature_id"]
            if type(sid) is not int or not 0 < sid < 2**32:
                raise ValueError("Invalid SID")
            sids[str(sid)] += 1
            canonical = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
            fingerprints.add(hashlib.sha256(canonical).digest())
            candidates = index.get(key(event, event["timestamp"]), set())
            number = event.get("pcap_cnt")
            if number is not None:
                matched = type(number) is int and number in candidates
                matches["frame_time_endpoints" if matched else "review"] += 1
            elif len(candidates) == 1:
                matches["unique_time_endpoints"] += 1
            else:
                matches["review"] += 1
    if not total:
        raise ValueError("Empty EVE input")
    return {"events": total, "alerts": sum(sids.values()), "distinct": len(fingerprints),
            "checks": dict(matches), "by_sid": dict(sids)}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("eve", type=Path)
    cli.add_argument("frames", type=Path)
    args = cli.parse_args()
    try:
        print(json.dumps(audit(args.eve, args.frames), indent=2, sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, csv.Error) as error:
        cli.exit(2, f"Cannot audit input ({type(error).__name__}). Check paths and schema.\n")
