"""The published coverage example must stay reproducible.

docs/coverage-example.md records 3/4 techniques covered (75.0%) with
T1112 missing for the shipped example rules. If a rule or technique
change moves that result, this test fails until the page is updated
with the new measured output.
"""
from pathlib import Path

from rulebench.coverage import coverage_report, load_techniques
from rulebench.rules import load_rules

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
PAGE = Path(__file__).resolve().parent.parent / "docs" / "coverage-example.md"


def test_example_coverage_matches_the_published_page():
    rules = load_rules(EXAMPLES / "rules")
    techniques = load_techniques(EXAMPLES / "techniques.json")
    report = coverage_report(rules, techniques)
    assert report["covered"] == ["T1059", "T1059.001", "T1105"]
    assert report["missing"] == ["T1112"]
    assert report["coverageRatio"] == 0.75


def test_coverage_page_records_the_measured_result():
    page = PAGE.read_text(encoding="utf-8")
    assert "75.0%" in page
    assert "T1112" in page
