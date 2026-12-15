# Network security lab portfolio

**Sanjev Rajaram** · Offline network forensics and control verification

I wanted to answer three questions with my lab evidence. Why did two Zeek passes disagree? Which alerts could I tie to individual packets and HTTP transactions? How could I tell whether firewall recovery actually succeeded?

I extracted four read-only tools from my course workflows and built small synthetic datasets so the checks run without a VM, privileged access or a network connection. The saved lab findings and synthetic examples are separate.

| Start here | What it covers |
| --- | --- |
| [Investigation notes](docs/investigations.md) | Checksum handling, alert interpretation and what the January case actually established |
| [Selected evidence](evidence/observations.md) | Reviewed lab counts, frame references, SSH timestamps and firewall counters |
| [Control verification](docs/controls.md) | Tested controls, rollback boundaries and proposed improvements |
| [Inputs and publication scope](docs/sources.md) | Source references, local acquisition, privacy choices and limitations |

## Try the synthetic examples

Use Python 3.11 or newer with its standard library. I tested the scripts on Ubuntu with Python 3.14. No pip packages, Zeek installation, Suricata service, root access or live capture are needed. Run these commands from the repository root.

```sh
python3 -B tools/zeek_summary.py examples/conn.zeek --http examples/http.zeek
python3 -B tools/eve_audit.py examples/events.ndjson examples/frames.tsv
python3 -B tools/http_join.py examples/http.zeek examples/events.ndjson
python3 -B tools/firewall_compare.py examples/before.save examples/after.save
python3 -B -m unittest discover -s tests -v
```

| Tool | Expected synthetic result |
| --- | --- |
| Zeek summary | 2 connections, 1 unlabeled, 13 TCP/UDP packets and 2 HTTP transactions |
| EVE audit | 3 events, 1 distinct alert matching frame, UTC time and both endpoints |
| HTTP join | 2 unique pairs, 0 transactions requiring review on either side |
| Firewall comparison | Equivalent within scope after ignoring one empty chain and its single unconditional jump |

Every file under [examples](examples/) is synthetic. The addresses and names are placeholders. The fixtures are deliberately small projections of the formats used by the tools. Do not load the example firewall snapshots into a running firewall.

## Using your own authorized logs

Keep logs and results outside this repository. Pass their paths in place of the example paths. Use a single run for each input and the same underlying capture for both sides of a comparison. Read the [input contracts](docs/tools.md) before interpreting the counts, especially unmatched transactions and missing service labels.

All four programs use only local files and write summaries to standard output. **No script here modifies SSH or firewall settings.** The [SSH example](configs/sshd-key-only.conf.example) can lock out users if installed. The [training rules](configs/training.rules) can affect live alert volume if enabled. I included them for review, with no installer or service automation.

## Authorship and assistance

I performed the course exercises in my lab, including interactive key setup, running privileged workflows and checking access from a second client. OpenAI Codex assisted with planning, code generation, log and packet correlation, troubleshooting, report drafting and validation. Codex also adapted the read-only scripts, wrote the synthetic examples and tests, and prepared this public-facing documentation from my saved work. Generated examples are labeled separately from observed results. The course and third-party datasets are excluded.
