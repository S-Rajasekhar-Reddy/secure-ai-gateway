"""The documentation: links that resolve, the quickstart's commands, and the known gaps in every list of them."""
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RELEASE_URL = "https://github.com/S-Rajasekhar-Reddy/secure-ai-gateway/blob/v1.0.0/"
DOCS = [ROOT / "README.md", *sorted(ROOT.glob("docs/*.md")), *ROOT.glob("CHANGELOG.md")]


def without_code(text: str) -> str:
    return re.sub(r"^```.*?^```$", "", text, flags=re.M | re.S)


def anchors(path: Path) -> set[str]:
    """As GitHub makes them: lower case, punctuation dropped, spaces to hyphens, -1, -2 ... for repeats."""
    seen, out = {}, set()
    for title in re.findall(r"^#{1,6} +(.+?) *$", without_code(path.read_text()), re.M):
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", title).lower()
        slug = re.sub(r"[^\w\- ]", "", title).replace(" ", "-")
        n = seen[slug] = seen.get(slug, -1) + 1
        out.add(f"{slug}-{n}" if n else slug)
    return out


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: str(p.relative_to(ROOT)))
def test_links_resolve(doc):
    text = re.sub(r"`[^`\n]*`", "", without_code(doc.read_text()))
    broken = []
    for url in re.findall(r"\]\(([^)\s]+)\)", text):
        if url.startswith(RELEASE_URL):  # the release notes: the files as they will be at the tag
            path, _, anchor = url[len(RELEASE_URL):].partition("#")
            target = ROOT / path
        elif re.match(r"[a-z]+:", url):
            continue
        else:
            path, _, anchor = url.partition("#")
            target = (doc.parent / path).resolve() if path else doc
        if not target.exists() or (anchor and anchor not in anchors(target)):
            broken.append(url)
    assert broken == []


def test_anchors_that_public_posts_link_to():
    assert {"phase-7-results-dec-2026", "phase-6-results-30-dec-2026"} <= anchors(ROOT / "README.md")


def test_the_readme_has_the_quickstart_s_commands():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import quickstart
    finally:
        sys.path.remove(str(ROOT / "scripts"))
    readme = (ROOT / "README.md").read_text()
    for command in [f"export GATEWAY_KEY={quickstart.KEY}", *quickstart.commands(8080)]:
        assert f"```bash\n{command}\n```" in readme


def scorecard() -> tuple[set[str], list[str]]:
    """The known gaps, and the total line's numbers."""
    text = (ROOT / "redteam/results/scorecard.md").read_text()
    gaps = set(re.findall(r"^\| ([A-G]\d\d) \|.*\| known gap \|$", text, re.M))
    total = re.search(r"^\| \*\*Total\*\* \| (\d+) \| (\d+) \|.*\| (\d+) \|$", text, re.M).groups()
    return gaps, list(total)


@pytest.mark.parametrize("doc, start, end", [
    ("README.md", "**13 known gaps.**", "It doesn't judge"),
    ("docs/history.md", "**Known gaps: what still gets through**", "**Prompt injection (area E)"),
    ("docs/release-notes-v1.0.0.md", "## Known gaps", "## Known flaws in the images"),
])
def test_known_gaps_are_the_scorecard_s(doc, start, end):
    gaps, (blocked, known, cases) = scorecard()
    text = (ROOT / doc).read_text()
    part = text[text.index(start):text.index(end, text.index(start))]
    assert set(re.findall(r"\b[A-G]\d\d\b", part)) == gaps and len(gaps) == int(known)
    assert f"{blocked} blocked, {known} known gaps" in text and f"{cases} " in text


def test_one_version_everywhere():
    import tomllib

    import yaml

    from gateway import __version__
    chart = yaml.safe_load((ROOT / "charts/secure-ai-gateway/Chart.yaml").read_text())
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert chart["version"] == chart["appVersion"] == project["version"] == __version__
    assert f"## {__version__} (" in (ROOT / "CHANGELOG.md").read_text()
