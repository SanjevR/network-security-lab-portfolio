# What changed my interpretation

## A service label can disappear while the packets are still there

I compared two offline Zeek passes on the same VM capture. One used normal checksum validation. The other used the -C option to skip that check. The second pass produced fewer connection records while accounting for more packets. I grouped TCP and UDP packets using both addresses, ports and transport, allowing for reversed direction. In the second pass, the logged packet counts agreed with the capture in all 367 groups.

The original counters agreed with the packets that passed an independent checksum check. I also found partial checksum values consistent with offload. That supports an explanation for the changed counts in this capture. It cannot identify the cause of every checksum warning. Fifteen records still had no service label. In one example a connection was already underway when capture began. I would preserve both passes and confirm the relevant exchanges before relying on either set of labels.

## One connection can carry several real alerts

In the September exercise I compared the baseline and custom Suricata runs separately. The two extra alerts came from training rules. A connectivity check really used GET, so the method rule worked even though the observed request was benign.

SID 2221033 was more interesting. Three alerts in one flow corresponded to three separate POSTs. Elsewhere three packets carried the same bytes at the same TCP sequence number. I counted that request once. I would investigate the sending process before deciding whether a header anomaly represented malicious activity.

I proposed grouping repeated notifications in the downstream alerting system for a single client, destination, method and path, keyed by flow for two seconds. The first notice would go out immediately. I would retain every EVE event and review changes in path and body size. I did not deploy suppression in Suricata. Native suppression could remove events from the stored evidence.

## What the January case established

One workstation sent two cleartext device profiles. Their distinct connections, request lengths and replies gave me stronger evidence than a single alert. The returned page contained profiling code and the forms reported hardware properties. I mapped that behavior to system information discovery (T1082). JavaScript execution (T1059.007) remained an inference because I lacked endpoint process evidence.

Both replies used HTTP 200 while reporting an archive error in the body. A larger encrypted transfer followed. Suricata counted 1,477,416 outbound frame bytes. After removing Ethernet headers and padding, 1,462,758 IP bytes remained. TCP payload totaled 1,420,986 bytes, including a repeated 1,376-byte range. Counting that range once produced the 1,419,610 bytes in Zeek orig_bytes. The difference in accounting does not reveal the content.

I would classify the disclosure as a confidentiality incident if the collection was unauthorized. The supplied Lumma alert was a scenario lead. The local rules did not reproduce it. I could not establish approval, malware identity, password theft, the encrypted content or successful containment. No incident firewall excerpt was available. The separate VM exercises cannot fill that gap.

[Selected measurements and proof pointers](../evidence/observations.md)
