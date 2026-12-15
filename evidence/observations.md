# Selected evidence from saved runs

These are measured results from private lab artifacts. I reduced the excerpts to fields relevant to each check. The repository's synthetic fixtures have different counts. Frame numbers are one-based, and log line numbers include headers. All times are UTC.

## Two Zeek passes on the same capture

| Measurement | Default | Checksum validation skipped (-C) |
| --- | ---: | ---: |
| Connection rows | 510 | 373 |
| Rows without a service label | 311 | 15 |
| TCP and UDP packets counted | 42,248 | 60,103 |
| Endpoint groups split over multiple rows | 137 | 1 |

I counted a combined service label as one connection. The packet totals above exclude 14 other packets from the 60,117-frame capture. The second pass preserved the original input and wrote separate logs.

## HTTP and IDS checks

In the September 2024 exercise, Zeek recorded 8 GET and 49 POST transactions. The 57 response codes comprised 53 instances of 200 and four of 304. Every Zeek HTTP row linked to a connection UID. I matched all 57 transactions to Suricata HTTP events. These counts describe requests and responses, not attacks.

| Run | EVE events | Alert events | Alerts matching packet number, time and endpoints |
| --- | ---: | ---: | ---: |
| Baseline | 934 | 53 | 53 |
| Baseline plus two training rules | 936 | 55 | 55 |

Both runs included 48 alerts for SID 2221033 and five for SID 2260002. The custom run added one each for SIDs 9000001 and 9000002. I counted the runs separately. In the custom event file, lines 236, 247 and 251 held transactions 0, 1 and 2 on a single connection. At frames 4330, 4332 and 4333, identical sequence numbers and bytes identified one repeated request instead.

## January 27, 2026 exercise

I matched eight Zeek transactions to eight HTTP events. Two profile submissions illustrate why the event packet number may differ from the request frame. These values are selected facts from the analysis. I excluded client identities, destinations, request strings, payloads and proprietary alert text.

| TCP stream | Request frames | Body bytes | Reply frame | Zeek HTTP line | EVE line | EVE packet |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 99 | 24595–24601 | 8,023 | 24616 | 12 | 481 | 24617 |
| 111 | 25280–25286 | 7,975 | 25300 | 15 | 542 | 25301 |

Zeek timed the first segments. Wireshark displayed the complete forms at reassembly. Each EVE HTTP event was recorded one packet after the reply. These were transaction events. The 287 local alerts concerned SMB and TCP conditions. See [the case limitations](../docs/investigations.md).

## Separate VM control checks

Selected fields from my December 14, 2026 SSH journal, records 5–7. The time column is the server log timestamp, truncated to milliseconds. I omitted keys and key identifiers.

| Server time | Client / source port | Observed message fragment |
| --- | --- | --- |
| 07:08:27.310 | Ubuntu / 55352 | Accepted publickey |
| 07:08:27.929 | Ubuntu / 55356 | Connection closed by authenticating user |
| 07:09:06.505 | Windows / 64352 | Accepted publickey |

The Ubuntu key command started at 07:08:21.652. The client recorded exit 255 on the separate password-only test and reported publickey as the only offered method. No password was submitted. The disconnect line by itself cannot establish the reason.

For the temporary IPv4 outbound policy, line 62 in the saved pre-probe and post-probe rule snapshots showed the following packet and byte counters. I omitted unrelated rules.

```text
[0:0] -A A10_14fb8b8fd8 -p tcp -m tcp --dport 80 -j DROP
[5:300] -A A10_14fb8b8fd8 -p tcp -m tcp --dport 80 -j DROP
```

Five kernel records for the same source port corresponded to one failed request with retries. The control check returned HTTP 204 before enforcement, timed out under the policy and returned 204 with the narrow exception. Four approved HTTPS checks passed during enforcement. The temporary rules were removed. This lab supplies no evidence of firewall enforcement for the January case.
