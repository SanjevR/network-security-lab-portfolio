# Verification before enforcement

## Implemented in the lab

**SSH.** I tested two passphrase-protected keys, one from Ubuntu and one from Windows, before removing password fallback. I preserved VirtualBox forwarding from 127.0.0.1 port 2222 to guest port 22. I checked the effective configuration, validated syntax and confirmed a fresh Windows login after reload. The earlier connection alone would have left recovery uncertain.

The saved [configuration example](../configs/sshd-key-only.conf.example) is an inert reference. Installing it changes authentication and can lock users out. Any future change needs a console recovery path, preserved authorized keys, checks for configuration precedence and a second working session. The public tree contains no key files, SSH installer or automated rollback service.

**Firewall.** I ran temporary controls in two separate labs. A timeout alone was ambiguous. I compared service health, name resolution, client results and kernel counters. In the outbound allowlist exercise, a legitimate check worked before enforcement, failed during enforcement and succeeded after a destination-specific exception. I removed the temporary rules and verified recovery.

In the earlier exercise a rollback assertion treated every remaining UFW chain as a failure. I checked the saved policies, ordered rules and targets. Eighteen empty chains with unconditional jumps accounted for the IPv4 difference. The [offline comparator](../tools/firewall_compare.py) handles that narrow case. A nonempty chain or a changed policy requires further review.

**IDS.** The two [local rules](../configs/training.rules) were used in offline IDS mode. They illustrate an exact DNS query match and a broad GET match, each limited by source. They neither prevent traffic nor independently identify an attack. Loading them in an operational sensor could affect alerting. The public tests use synthetic events and do not load rules into a sensor.

## Proposed improvements

These are targets from my hardening plan. They have not been demonstrated in production. The thresholds are pilot criteria I chose.

| Priority | Owner and change | Evidence required before expansion |
| --- | --- | --- |
| First 30 days | Network operations, record gateway decisions (AU-12) | Match 10 permitted and 10 denied synthetic flows to 20 correct actions and rule IDs. Each record must arrive within 60 seconds. |
| First 30 days | DNS team, test managed filtering (CIS 9.2) | Deny all ten local blocked-name tests and answer all ten approved-name tests correctly. |
| By day 60 | Log team, check retention and delivery (AU-11) | Retrieve five of five test records at each simulated age of 1, 30 and 90 days. Verify real retention again after 90 days. |
| By day 90 | Network security, pilot default deny with exceptions (SC-7(5)) | Per IP version, log three of three blocked trials, pass four HTTPS and two DNS checks, retain management access and verify that a timed exception expires. |

For the January case I would first confirm monitoring coverage. I would require an active quarantine state, a working response channel and no other new outbound flows for 15 minutes. A silent sensor cannot demonstrate isolation. I would request the missing gateway and address translation records before claiming a specific enforcement outcome.
