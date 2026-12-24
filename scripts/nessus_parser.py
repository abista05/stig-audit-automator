#!/usr/bin/env python3
"""Parse Nessus/ACAS (.nessus) XML exports into a prioritized CSV report."""

import argparse
import csv
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SEVERITY_MAP = {
    "4": "Critical",
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "Info",
}


def parse_nessus(xml_path: Path, min_severity: int = 2) -> list[dict[str, str]]:
    """Extract findings at or above min_severity from a .nessus XML file."""
    tree = ET.parse(xml_path)
    root = tree.getroot()
    findings: list[dict[str, str]] = []

    for host in root.findall(".//ReportHost"):
        host_name = host.get("name", "unknown")
        for item in host.findall("ReportItem"):
            severity_num = int(item.get("severity", "0"))
            if severity_num < min_severity:
                continue

            findings.append({
                "Host": host_name,
                "Severity": SEVERITY_MAP.get(str(severity_num), "Unknown"),
                "Severity_Num": str(severity_num),
                "Plugin_ID": item.get("pluginID", ""),
                "Plugin_Name": item.get("pluginName", ""),
                "Port": item.get("port", ""),
                "Protocol": item.get("protocol", ""),
                "CVE": ", ".join(c.text for c in item.findall("cve") if c.text),
                "Synopsis": (item.findtext("synopsis") or "").strip(),
                "Solution": (item.findtext("solution") or "").strip(),
            })

    findings.sort(key=lambda r: int(r["Severity_Num"]), reverse=True)
    return findings


def write_csv(findings: list[dict[str, str]], output_path: Path) -> None:
    """Write parsed findings to a CSV file."""
    fieldnames = [
        "Host", "Severity", "Plugin_ID", "Plugin_Name",
        "Port", "Protocol", "CVE", "Synopsis", "Solution",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(findings)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Parse a .nessus XML scan file into a prioritized CSV report."
    )
    parser.add_argument("input", type=Path, help="Path to the .nessus XML file")
    parser.add_argument(
        "-o", "--output", type=Path, default=Path("findings_summary.csv"),
        help="Output CSV path (default: findings_summary.csv)",
    )
    parser.add_argument(
        "--min-severity", type=int, default=2, choices=[0, 1, 2, 3, 4],
        help="Minimum severity to include: 0=Info, 1=Low, 2=Medium, 3=High, 4=Critical",
    )
    args = parser.parse_args()

    if not args.input.is_file():
        print(f"Error: file not found: {args.input}", file=sys.stderr)
        return 1

    findings = parse_nessus(args.input, min_severity=args.min_severity)
    write_csv(findings, args.output)
    print(f"Wrote {len(findings)} findings to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
