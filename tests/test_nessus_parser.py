import csv
import sys
from pathlib import Path

# Allow importing scripts/nessus_parser.py when running pytest from repo root
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from nessus_parser import parse_nessus, write_csv  # noqa: E402

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "sample.nessus"


def test_parse_nessus_filters_and_sorts():
    findings = parse_nessus(FIXTURE_PATH, min_severity=2)

    assert len(findings) == 2
    # Highest severity should come first
    assert findings[0]["Severity"] == "Critical"
    assert findings[0]["Plugin_ID"] == "97833"
    assert findings[0]["CVE"] == "CVE-2017-0144, CVE-2017-0145"
    assert findings[1]["Severity"] == "Medium"
    assert findings[1]["Host"] == "192.168.10.25"


def test_parse_nessus_high_only():
    findings = parse_nessus(FIXTURE_PATH, min_severity=3)

    assert len(findings) == 1
    assert findings[0]["Severity"] == "Critical"


def test_write_csv_creates_expected_columns(tmp_path: Path):
    findings = parse_nessus(FIXTURE_PATH, min_severity=2)
    output_csv = tmp_path / "out.csv"

    write_csv(findings, output_csv)

    with output_csv.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    assert len(rows) == 2
    assert rows[0]["Plugin_ID"] == "97833"
    assert "Severity_Num" not in rows[0]
