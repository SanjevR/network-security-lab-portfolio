# Sources, permissions and privacy

I based this portfolio on my network security coursework. I rewrote the public explanations and adapted the analysis tools to run against small invented fixtures. The repository contains no instructor handouts, original captures, supplied alerts, third-party rule packs, coursework PDFs, other people's records, screenshots, SSH keys or original Git objects.

## Finding the inputs

Authorized students can obtain the original material in the course Canvas modules below. Other readers should request access from the instructor or data publisher, or use the included synthetic examples. The course filenames identify the specific versions used. They are not download links. The date in a filename is not necessarily the capture date.

| Input | How I obtained it or where to request it |
| --- | --- |
| Assignment handouts 3 through 15 | Corresponding Canvas assignment pages. Request the original handout from the instructor if access has expired. |
| 2025-01-22-traffic-analysis-exercise.pcap | Assignment 3 exercise materials. This dataset is excluded and not needed for the public tests. |
| 2024-09-04-traffic-analysis-exercise.pcap and its matching alerts text file | Assignment 5 materials, reused in Modules 7 and 8. Ask the instructor for the matching pair. |
| 2026-01-31-traffic-analysis-exercise.pcap | Module 12 incident exercise, reused in Modules 13 and 15. The analyzed packets were dated January 27 UTC. |
| VM traffic, control snapshots and access checks | My own lab in Modules 4, 6, 9 and 10. Only selected measurements and reduced excerpts are included. |
| Mapping and planning work | My analysis in Modules 11 through 15. The observations and proposals here condense that work. |

I found no explicit public redistribution grant for the teaching materials or third-party captures in the supplied files. Course access does not establish republication rights. I excluded those files, the original rule collections and packaged software. No license for those materials is implied. I have not selected a software license for this repository.

If you have permission to use course inputs, keep them outside the checkout in an isolated analysis environment. Compare file hashes with the versions supplied by your instructor and use saved Zeek ASCII and Suricata EVE outputs from the same capture. The public tools do not need packet payloads. Never replay the captures or open embedded links or extracted programs to run these examples.

## References used in the coursework

* [MITRE ATT&CK T1082](https://attack.mitre.org/techniques/T1082/) and [T1059.007](https://attack.mitre.org/techniques/T1059/007/) for behavior mapping.
* [NIST SP 800-53 Rev. 5](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-53r5.pdf) for control references.
* [NIST SP 800-61 Rev. 3](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-61r3.pdf) for incident classification and response improvement.
* [CIS Control 9](https://cas.docs.cisecurity.org/en/latest/source/Controls9/) for DNS filtering and [CIS Control 13](https://cas.docs.cisecurity.org/en/latest/source/Controls13/) for alert tuning.

## Publication boundary

I excluded raw traffic and application records because they may contain identifiers, authentication data, session values or private content. I retained selected protocol facts, my own VM context and small reviewed rule examples. The examples use documentation addresses and invented values. Treat all new files as private until reviewed. Ignore patterns reduce accidental additions but cannot protect a tracked file or cleanse earlier history.
