from pathlib import Path
import unittest

from scripts.vuln_prioritizer import parse_openvas, parse_trivy, prioritize, render_markdown


ROOT = Path(__file__).resolve().parents[1]


class VulnerabilityPrioritizerTests(unittest.TestCase):
    def test_parse_trivy_report(self):
        findings = parse_trivy(ROOT / "data" / "trivy-sample.json")
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0].source, "trivy")

    def test_parse_openvas_report(self):
        findings = parse_openvas(ROOT / "data" / "openvas-sample.csv")
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[1].severity, "HIGH")

    def test_prioritization_orders_highest_first(self):
        findings = prioritize(parse_trivy(ROOT / "data" / "trivy-sample.json") + parse_openvas(ROOT / "data" / "openvas-sample.csv"))
        self.assertGreaterEqual(findings[0].priority_score, findings[-1].priority_score)

    def test_markdown_report_contains_table(self):
        report = render_markdown(prioritize(parse_openvas(ROOT / "data" / "openvas-sample.csv")))
        self.assertIn("Vulnerability prioritization report", report)
        self.assertIn("| Priority |", report)


if __name__ == "__main__":
    unittest.main()
