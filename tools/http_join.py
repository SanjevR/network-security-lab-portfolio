"""Match Zeek HTTP transactions to Suricata HTTP events from one offline run."""
import argparse
import json
import math
from collections import defaultdict
from datetime import datetime
from pathlib import Path

if __package__:
    from .zeek_summary import records
else:
    from zeek_summary import records

FIELDS = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
          "trans_depth", "method", "host", "uri", "status_code")


def correlate(http, eve, seconds=10):
    """Count mutually unique matches. No raw fields are returned."""
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("Use a finite positive comparison window")
    zeek = defaultdict(list)
    ids = set()
    for t, uid, src, sport, dst, dport, depth, method, host, uri, code in records(http, FIELDS):
        tx = (uid, int(depth))
        if tx in ids or int(depth) < 1 or not math.isfinite(float(t)):
            raise ValueError("Bad Zeek transaction")
        ids.add(tx)
        if "-" in (uid, src, sport, dst, dport, method, host, uri, code):
            continue
        key = (src, sport, dst, dport, int(depth) - 1, method, host.lower(), uri, code)
        zeek[key].append((float(t), tx))

    candidates = []
    degree = defaultdict(int)
    with eve.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            event = json.loads(line)
            if event["event_type"] != "http":
                continue
            stamp = datetime.fromisoformat(event["timestamp"])
            if stamp.tzinfo is None:
                raise ValueError("Timezone missing")
            h = event["http"]
            key = (event["src_ip"], str(event["src_port"]), event["dest_ip"],
                   str(event["dest_port"]), event.get("tx_id"), h.get("http_method"),
                   (h.get("hostname") or "").lower(), h.get("url"), str(h.get("status")))
            # EVE can be written at response time, after the Zeek request timestamp.
            choices = [tx for started, tx in zeek.get(key, ())
                       if 0 <= stamp.timestamp() - started <= seconds]
            candidates.append(choices)
            for tx in choices:
                degree[tx] += 1
    matched = sum(len(c) == 1 and degree[c[0]] == 1 for c in candidates)
    return {"zeek_transactions": len(ids), "eve_http": len(candidates),
            "unique_pairs": matched, "zeek_review": len(ids) - matched,
            "eve_review": len(candidates) - matched}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("http", type=Path)
    cli.add_argument("eve", type=Path)
    cli.add_argument("--seconds", type=float, default=10)
    args = cli.parse_args()
    try:
        print(json.dumps(correlate(args.http, args.eve, args.seconds), indent=2))
    except (OSError, ValueError, KeyError, AttributeError, TypeError, OverflowError) as error:
        cli.exit(2, f"Cannot join inputs ({type(error).__name__}). Check paths and schema.\n")
