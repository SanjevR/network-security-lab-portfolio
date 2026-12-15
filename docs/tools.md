# Offline input contracts and limits

The command examples in the [README](../README.md) are the supported starting point. Use regular local files from an authorized source. All four tools process data in memory and assume UTF-8 text. Treat inputs as private even if the reported output is small. These are analysis tools, not redaction utilities.

## Zeek counts

[zeek_summary.py](../tools/zeek_summary.py) accepts a tab-separated Zeek connection log and an optional HTTP log. A #fields line names each column. The synthetic files have a .zeek suffix here only to distinguish them from local log exports. They contain TSV data, not Zeek program code.

* One connection UID must identify one conn.log row. A dash in service means that row lacks a label. Application evidence may still exist elsewhere.
* TCP and UDP packet totals add orig_pkts and resp_pkts. They exclude other protocols.
* An HTTP transaction is one uid and trans_depth pair, even if the request spans many frames. Duplicate pairs fail the check. Exact response codes are counted once. No separate 2xx subtotal is added to those counts.
* The tool reports missing connection links. Methods outside the fixed vocabulary and invalid or missing status codes go in other_or_missing.

## EVE and frame index

[eve_audit.py](../tools/eve_audit.py) reads one JSON object per line. It counts only alert events toward SID totals. A canonical JSON hash detects identical records regardless of key order. Repeated alerts with different timestamps or transaction IDs remain separate.

Use a tab-delimited index like [frames.tsv](../examples/frames.tsv). Copy one-based packet numbers and timezone-aware ISO 8601 timestamps from the same saved capture. Keep packet direction, use transport names such as TCP or UDP, and preserve the exact address representation and both ports. The fixture contains selected frames only.

With pcap_cnt, the frame number, time and ordered endpoints must agree. Without it, the tool accepts a unique time and endpoint match as weaker evidence. A conflict goes into review. A matching frame can be the packet that triggered logging, several packets beyond the start of an application request. An alert is not a verdict.

## HTTP correlation

[http_join.py](../tools/http_join.py) reads Zeek HTTP rows and Suricata HTTP events. It compares ordered addresses and ports, method, lowercased host, exact URI including query, final status and request order. It compares Zeek trans_depth minus one to EVE tx_id, as observed in these HTTP/1 runs. It never prints those request fields.

The default window allows EVE to follow the Zeek request timestamp by up to ten seconds. Use `--seconds 30` to investigate longer responses. A candidate counts only if neither side has another possible match. Incomplete rows, timing differences, normalized paths, connection reuse, missing transactions or a different numbering convention can prevent a match. Check the original frames privately before drawing conclusions. Counts alone do not establish payload equivalence.

## Firewall comparison

[firewall_compare.py](../tools/firewall_compare.py) reads two plain IPv4 iptables-save files with explicit filter policies, chain counters and no per-rule counter prefixes. It ignores comments and chain counters, compares policies and ordered rules within each chain, and tolerates a narrow set of empty UFW primary chains. Each ignored chain must have no rules and either no reference or one exact unconditional jump from the expected built-in chain. Differences in other rules, including Docker chains, remain visible.

Exit code 0 means equivalent within this model, 1 means different, and 2 means the input cannot be compared. Use complete snapshots from the same host and backend. The tool cannot verify native nftables, IPv6, UFW files, forwarding outside the snapshots, active connection state or management reachability. The original lab included separate recovery checks. A successful file comparison alone cannot authorize a live change.
