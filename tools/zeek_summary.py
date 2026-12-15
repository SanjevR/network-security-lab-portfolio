"""Read saved default-format Zeek ASCII logs. Emit counts, never whole rows."""
import argparse
import json
import re
from collections import Counter
from pathlib import Path


def records(path, required):
    """Project only required fields. Reject format drift and truncated records."""
    columns = None
    with path.open(encoding="utf-8") as src:
        for n, line in enumerate(src, 1):
            line = line.rstrip("\r\n")
            if line.startswith("#separator "):
                if line != r"#separator \x09":
                    raise ValueError("Expected tab-separated Zeek logs")
                columns = None
            elif line.startswith("#fields\t"):
                columns = line.split("\t")[1:]
                if len(set(columns)) != len(columns) or not set(required) <= set(columns):
                    raise ValueError(f"Unexpected fields on line {n}")
                positions = [columns.index(field) for field in required]
            elif line and not line.startswith("#"):
                cells = line.split("\t")
                if columns is None or len(cells) != len(columns):
                    raise ValueError(f"Bad row or missing header at line {n}")
                yield tuple(cells[i] for i in positions)
    if columns is None:
        raise ValueError("Missing Zeek fields header")


def summarize(conn, http=None):
    seen = set()
    missing = packets = 0
    for uid, service, proto, sent, received in records(
        conn, ("uid", "service", "proto", "orig_pkts", "resp_pkts")
    ):
        if uid in seen or uid in ("", "-"):
            raise ValueError("Expected unique connection UIDs within one run")
        seen.add(uid)
        missing += service == "-"
        if proto in {"tcp", "udp"}:
            if not all(re.fullmatch("[0-9]+", x) for x in (sent, received)):
                raise ValueError("Missing or invalid transport counters")
            packets += int(sent) + int(received)
    result = {"connections": len(seen), "unlabeled": missing, "tcp_udp_packets": packets}
    if http is None:
        return result

    methods, codes = Counter(), Counter()
    transactions = set()
    unlinked = 0
    fields = ("uid", "trans_depth", "method", "status_code")
    for uid, depth, method, code in records(http, fields):
        if (uid, depth) in transactions or not depth.isdecimal() or uid in ("", "-"):
            raise ValueError("Ambiguous HTTP transaction")
        transactions.add((uid, depth))
        unlinked += uid not in seen
        # Don't print arbitrary strings from protocol fields.
        standard = {"GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "PATCH", "TRACE"}
        methods[method if method in standard else "other_or_missing"] += 1
        codes[code if re.fullmatch("[1-5][0-9]{2}", code) else "other_or_missing"] += 1
    result["http"] = {"transactions": len(transactions), "methods": dict(methods),
                      "status_codes": dict(codes), "unlinked": unlinked}
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("conn", type=Path)
    cli.add_argument("--http", type=Path)
    args = cli.parse_args()
    try:
        print(json.dumps(summarize(args.conn, args.http), indent=2, sort_keys=True))
    except (ValueError, OSError) as error:
        cli.exit(2, f"Cannot summarize input ({type(error).__name__}). Check paths and schema.\n")
