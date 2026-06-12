from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Iterable


SEVERITY_BASE_SCORE = {
    "UNKNOWN": 0.0,
    "LOW": 2.0,
    "MEDIUM": 5.0,
    "HIGH": 8.0,
    "CRITICAL": 9.5,
}


@dataclass(frozen=True)
class Vulnerability:
    source: str
    vulnerability_id: str
    asset: str
    package: str
    installed_version: str
    fixed_version: str
    severity: str
    cvss: float
    title: str
    solution: str
    references: tuple[str, ...] = ()

    @property
    def priority_score(self) -> float:
        fix_bonus = 0.7 if self.fixed_version else 0.0
        critical_bonus = 0.5 if self.severity.upper() == "CRITICAL" else 0.0
        return round(max(self.cvss, SEVERITY_BASE_SCORE.get(self.severity.upper(), 0.0)) + fix_bonus + critical_bonus, 2)

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "vulnerability_id": self.vulnerability_id,
            "asset": self.asset,
            "package": self.package,
            "installed_version": self.installed_version,
            "fixed_version": self.fixed_version,
            "severity": self.severity.upper(),
            "cvss": self.cvss,
            "priority_score": self.priority_score,
            "title": self.title,
            "solution": self.solution,
            "references": list(self.references),
        }


def parse_trivy(path: Path) -> list[Vulnerability]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    findings: list[Vulnerability] = []
    for result in payload.get("Results", []):
        asset = result.get("Target", "unknown")
        for vuln in result.get("Vulnerabilities", []) or []:
            severity = str(vuln.get("Severity", "UNKNOWN")).upper()
            cvss = extract_cvss(vuln)
            findings.append(
                Vulnerability(
                    source="trivy",
                    vulnerability_id=str(vuln.get("VulnerabilityID", "")),
                    asset=asset,
                    package=str(vuln.get("PkgName", "")),
                    installed_version=str(vuln.get("InstalledVersion", "")),
                    fixed_version=str(vuln.get("FixedVersion", "")),
                    severity=severity,
                    cvss=cvss,
                    title=str(vuln.get("Title") or vuln.get("Description") or vuln.get("VulnerabilityID", "")),
                    solution=f"Upgrade {vuln.get('PkgName', 'package')} to {vuln.get('FixedVersion', 'a fixed version')}.",
                    references=tuple(vuln.get("References", [])[:5]),
                )
            )
    return findings


def parse_openvas(path: Path) -> list[Vulnerability]:
    findings: list[Vulnerability] = []
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            severity = normalize_openvas_severity(row.get("Severity", ""))
            findings.append(
                Vulnerability(
                    source="openvas",
                    vulnerability_id=row.get("CVE", "") or row.get("NVT OID", ""),
                    asset=row.get("Host", "unknown"),
                    package=row.get("Port", ""),
                    installed_version="",
                    fixed_version="",
                    severity=severity,
                    cvss=float(row.get("CVSS", "0") or 0),
                    title=row.get("NVT Name", ""),
                    solution=row.get("Solution", "") or "Validate service configuration and apply vendor remediation.",
                    references=tuple(filter(None, [row.get("References", "")])),
                )
            )
    return findings


def extract_cvss(vuln: dict[str, object]) -> float:
    cvss = vuln.get("CVSS", {})
    if isinstance(cvss, dict):
        for vendor in ("nvd", "redhat", "ghsa"):
            vendor_score = cvss.get(vendor)
            if isinstance(vendor_score, dict):
                for key in ("V3Score", "V2Score"):
                    value = vendor_score.get(key)
                    if isinstance(value, (int, float)):
                        return float(value)
    return SEVERITY_BASE_SCORE.get(str(vuln.get("Severity", "UNKNOWN")).upper(), 0.0)


def normalize_openvas_severity(value: str) -> str:
    upper = value.upper()
    if upper in SEVERITY_BASE_SCORE:
        return upper
    try:
        score = float(value)
    except ValueError:
        return "UNKNOWN"
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def prioritize(findings: Iterable[Vulnerability]) -> list[Vulnerability]:
    return sorted(findings, key=lambda item: (item.priority_score, item.cvss, item.vulnerability_id), reverse=True)


def render_json(findings: list[Vulnerability]) -> str:
    return json.dumps([finding.to_dict() for finding in findings], indent=2, sort_keys=True)


def render_markdown(findings: list[Vulnerability]) -> str:
    lines = [
        "# Vulnerability prioritization report",
        "",
        f"Total findings: {len(findings)}",
        "",
        "| Priority | Severity | CVSS | Source | Asset | ID | Package/Port | Fix |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for finding in findings:
        lines.append(
            "| "
            + " | ".join(
                [
                    f"{finding.priority_score:.2f}",
                    finding.severity,
                    f"{finding.cvss:.1f}",
                    finding.source,
                    finding.asset,
                    finding.vulnerability_id,
                    finding.package,
                    finding.fixed_version or finding.solution.replace("|", "/"),
                ]
            )
            + " |"
        )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Prioritize Trivy and OpenVAS findings.")
    parser.add_argument("--trivy", type=Path, action="append", default=[])
    parser.add_argument("--openvas", type=Path, action="append", default=[])
    parser.add_argument("--format", choices=["md", "json"], default="md")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    findings: list[Vulnerability] = []
    for path in args.trivy:
        findings.extend(parse_trivy(path))
    for path in args.openvas:
        findings.extend(parse_openvas(path))
    prioritized = prioritize(findings)
    print(render_json(prioritized) if args.format == "json" else render_markdown(prioritized), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
