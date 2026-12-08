"""Checks for the Why quantum readiness now background page (GitHub issue #193).

The page cites dated government sources on post-quantum transition timelines.
These tests guard the properties issue #193 lists as acceptance criteria: the
six sections appear in order, every required date and standard name is present,
every link is an ``https://`` URL, relative links resolve, the page states that
HarvestGuard does not determine quantum readiness, and it avoids the banned
claim phrases. They check structure and wording boundaries, not whether each
external source still says what the page reports.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
PAGE = ROOT / "docs" / "WHY_QUANTUM_READINESS_NOW.md"
README = ROOT / "README.md"

SECTION_HEADINGS = (
    "## The threat",
    "## NIST standards",
    "## NIST IR 8547",
    "## CNSA 2.0",
    "## US federal direction",
    "## Where HarvestGuard fits",
)

REQUIRED_TOKENS = (
    "2030",
    "2035",
    "2033",
    "2027-01-01",
    "2030-12-31",
    "2031-12-31",
    "FIPS 203",
    "FIPS 204",
    "FIPS 205",
    "M-23-02",
    "CNSA 2.0",
)

BANNED_PHRASES = (
    "quantum-ready",
    "migrate to",
    "recommended remediation",
)

LINK_RE = re.compile(r"\]\(([^)\s]+)\)")


def _flat(text: str) -> str:
    """Line-wrap-insensitive copy: these assertions are about prose, not layout."""
    return " ".join(text.split())


def _anchor(heading_text: str) -> str:
    """Slugify a Markdown heading the way GitHub generates its anchor."""
    slug = heading_text.strip().lower()
    slug = re.sub(r"[^\w\- ]+", "", slug, flags=re.UNICODE)
    return slug.replace(" ", "-")


def _anchors(markdown_path: Path) -> set[str]:
    return {
        _anchor(match.group(1))
        for match in re.finditer(
            r"^#{1,6}\s+(.+?)\s*$", markdown_path.read_text(encoding="utf-8"), flags=re.MULTILINE
        )
    }


@pytest.fixture(scope="module")
def page() -> str:
    return PAGE.read_text(encoding="utf-8")


def test_page_exists_and_opens_with_its_title(page):
    assert PAGE.is_file()
    assert page.splitlines()[0] == "# Why quantum readiness now"


def test_page_has_the_six_sections_in_order(page):
    headings = [line for line in page.splitlines() if line.startswith("## ")]
    assert headings == list(SECTION_HEADINGS)


@pytest.mark.parametrize("token", REQUIRED_TOKENS)
def test_page_contains_each_required_date_or_standard(page, token):
    assert token in page, f"missing required token: {token}"


def test_page_names_executive_order_14412(page):
    assert "Executive Order 14412" in page or "EO 14412" in page


def test_every_link_is_https_or_a_relative_repository_path(page):
    targets = LINK_RE.findall(page)
    assert targets
    for target in targets:
        assert not target.startswith(("http://", "mailto:")), target
        if "://" in target:
            assert target.startswith("https://"), target


def test_relative_links_and_anchors_resolve(page):
    for target in LINK_RE.findall(page):
        if target.startswith("https://"):
            continue
        path, _, anchor = target.partition("#")
        resolved = (PAGE.parent / path).resolve() if path else PAGE
        assert resolved.exists(), f"broken link: {target}"
        if anchor:
            assert anchor in _anchors(resolved), f"broken anchor: {target}"


def test_page_links_the_readme_pqc_inventory_section(page):
    assert "../README.md#pqc-readiness-starts-with-inventory" in page
    assert "## PQC readiness starts with inventory" in README.read_text(encoding="utf-8")


def test_page_states_harvestguard_does_not_determine_quantum_readiness(page):
    assert "does not determine quantum readiness" in _flat(page)


def test_harvestguard_section_bounds_what_the_inventory_shows(page):
    section = _flat(page.split("## Where HarvestGuard fits", 1)[1]).lower()
    for limit in ("runtime use", "crypto-agility", "exploitability", "business impact"):
        assert limit in section, f"HarvestGuard section no longer disclaims: {limit}"


@pytest.mark.parametrize("phrase", BANNED_PHRASES)
def test_page_avoids_banned_claim_phrases(page, phrase):
    assert phrase not in page.lower(), f"page contains banned phrase: {phrase}"
