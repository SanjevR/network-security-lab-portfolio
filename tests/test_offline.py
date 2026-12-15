"""Only synthetic inputs. Run with python3 -B -m unittest discover -s tests -v."""
import json
import tempfile
import unittest
from pathlib import Path

from tools.eve_audit import audit
from tools.firewall_compare import compare, normalize
from tools.http_join import correlate
from tools.zeek_summary import summarize

BASE = Path(__file__).resolve().parents[1] / "examples"
HTTP = BASE / "http.zeek"
CONN = BASE / "conn.zeek"
EVENTS = BASE / "events.ndjson"
FRAMES = BASE / "frames.tsv"
OLD = BASE / "before.save"
NEW = BASE / "after.save"


class OfflineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)

    def variant(self, path, text):
        out = self.tmp / path.name
        out.write_text(text)
        return out

    def test_transactions_not_connections(self):
        result = summarize(CONN, HTTP)
        self.assertEqual(result["tcp_udp_packets"], 13)
        self.assertEqual(result["unlabeled"], 1)
        self.assertEqual(result["http"], {"transactions": 2, "methods": {"GET": 1, "POST": 1},
                                          "status_codes": {"200": 1, "204": 1}, "unlinked": 0})

    def test_invalid_or_repeated_rows(self):
        for line in ["bad\n", HTTP.read_text().splitlines(True)[-1]]:
            with self.assertRaises(ValueError):
                summarize(CONN, self.variant(HTTP, HTTP.read_text() + line))

    def test_free_text_not_returned(self):
        modified = HTTP.read_text().replace("POST", "UNEXPECTED").replace("204", "UNEXPECTED")
        data = summarize(CONN, self.variant(HTTP, modified))
        self.assertNotIn("UNEXPECTED", json.dumps(data))

    def test_endpoint_timestamp_and_frame(self):
        result = audit(EVENTS, FRAMES)
        self.assertEqual(result["alerts"], 1)
        self.assertEqual(result["checks"], {"frame_time_endpoints": 1})
        for wrong in ["53000", "52001"]:
            table = self.variant(FRAMES, FRAMES.read_text().replace("52000", wrong))
            self.assertEqual(audit(EVENTS, table)["checks"], {"review": 1})

    def test_ambiguous_frame_and_offset(self):
        row = json.loads(EVENTS.read_text().splitlines()[0])
        del row["pcap_cnt"]
        row["timestamp"] = "2025-01-01T01:00:00.150000+01:00"
        events = self.variant(EVENTS, json.dumps(row))
        self.assertEqual(audit(events, FRAMES)["checks"], {"unique_time_endpoints": 1})
        duplicate = FRAMES.read_text().splitlines(True)[1].replace("4\t", "7\t", 1)
        frames = self.variant(FRAMES, FRAMES.read_text() + duplicate)
        self.assertEqual(audit(events, frames)["checks"], {"review": 1})

    def test_duplicates_reported(self):
        result = audit(self.variant(EVENTS, EVENTS.read_text() * 2), FRAMES)
        self.assertEqual((result["alerts"], result["distinct"]), (2, 1))

    def test_join(self):
        self.assertEqual(correlate(HTTP, EVENTS)["unique_pairs"], 2)
        self.assertEqual(correlate(HTTP, EVENTS, .01)["unique_pairs"], 0)
        with self.assertRaises(ValueError):
            correlate(HTTP, EVENTS, -1)

    def test_join_does_not_guess(self):
        dup = self.variant(EVENTS, EVENTS.read_text() * 2)
        self.assertEqual(correlate(HTTP, dup)["unique_pairs"], 0)
        for before, after in [("/demo", "/other"), ("52000", "52001"), ("200", "404")]:
            path = self.variant(HTTP, HTTP.read_text().replace(before, after))
            self.assertGreater(correlate(path, EVENTS)["zeek_review"], 0)

    def test_inert_chains(self):
        result = compare(OLD, NEW)
        self.assertTrue(result["equivalent_in_scope"])
        self.assertEqual(result["after"]["jumps_ignored"], 1)

    def test_rule_changes_stay_visible(self):
        src = NEW.read_text()
        jump = "-A OUTPUT -j ufw-before-output"
        for original, revised in [
            ("OUTPUT ACCEPT", "OUTPUT DROP"),
            ("COMMIT", "-A ufw-before-output -j DROP\nCOMMIT"),
            ("--dport 25", "--dport 26"),
            (jump, jump + "\n" + jump),
            (jump, "-A OUTPUT -p udp -j ufw-before-output"),
            (jump, "-A INPUT -j ufw-before-output"),
        ]:
            changed = self.variant(NEW, src.replace(original, revised))
            self.assertFalse(compare(OLD, changed)["equivalent_in_scope"])

    def test_incomplete_snapshots(self):
        for bad in ["", "*filter\nCOMMIT", OLD.read_text().replace("COMMIT", "")]:
            with self.assertRaises(ValueError):
                normalize(bad)
