import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import forensics_master_FINAL as M

class Iocs(unittest.TestCase):
    DATA = {"critical": [{"source": "AUTH", "desc": "Brute force", "ts": "2026-01-04 10:00:00", "data": {"ip": "45.9.148.3"}}, {"source": "AUTH", "desc": "Brute force", "ts": "2026-01-04 11:00:00", "data": {"ip": "45.9.148.3"}}],
            "high": [{"source": "NET", "desc": "Odd traffic", "ts": "", "data": "10.0.0.5 to 8.8.4.4"}], "medium": [], "timeline": [], "external_ips": ["1.1.1.1"], "c2_indicators": [], "registry_hits": []}
    def test_flagged_with_activity(self):
        r = M.ioc_flag(self.DATA, None); v = {x["value"]: x for x in r}
        self.assertEqual(set(v), {"45.9.148.3", "8.8.4.4"})           # private and merely observed addresses are not IOCs
        x = v["45.9.148.3"]; self.assertEqual((x["sev"], x["count"], x["first"], x["last"]), ("CRITICAL", 2, "2026-01-04 10:00:00", "2026-01-04 11:00:00")); self.assertIn("Brute force", x["what"]); self.assertEqual(r[0], x)
    def test_iocs_come_right_after_summary(self):
        b = M.rpt_blocks("linux", "/e", self.DATA, {}, [], None, None, ioc_rows=M.ioc_flag(self.DATA, None))
        h = [x[1] for x in b if x[0] == "h1"]; self.assertTrue(h[1].startswith("2. Indicators of Compromise"), h)
    def test_no_reputation_options_left(self):
        src = open(M.__file__, encoding="utf-8").read().lower()
        for w in ("vt_key", "abuse_key", "virustotal", "abuseipdb"): self.assertNotIn(w, src)
if __name__ == "__main__": unittest.main()
