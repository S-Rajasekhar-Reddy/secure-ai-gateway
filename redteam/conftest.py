"""Runs the red-team cases against the deployed app (FastAPI) and writes the scorecard. `make redteam` runs all of it;
`pytest redteam -k G07` runs one case and leaves the scorecard alone. `make redteam-holdback` runs all of it with other stream holdbacks."""
import json
import platform
from pathlib import Path

import pytest

from gateway.config import GatewayConfig
from tests.conftest import make_client, serve, upstream  # noqa: F401  (fixtures; make_client uses `framework` below)

from .harness import STATUSES, Outcome, scorecard

HERE = Path(__file__).parent
RESULTS = HERE / "results"
_OUTCOMES = pytest.StashKey[dict[str, Outcome]]()
_running: list[str] = [""]  # the id of the case that runs now
_held_back: set[str] = set()   # with --holdback: the cases in which a stream was inspected


@pytest.fixture
def framework():
    return "fastapi"  # the deployed app only; tests/ also covers plain Starlette


@pytest.fixture
def client(make_client):  # noqa: F811
    return make_client()


@pytest.fixture
def outcome(request) -> Outcome:
    return _outcome(request.node)


def _outcome(item) -> Outcome | None:
    mark = item.get_closest_marker("redteam_case")
    return mark.args[0] if mark else None


def pytest_addoption(parser):
    parser.addoption("--scorecard", action="store_true", help="write redteam/results/ (needs a run of all cases)")
    parser.addoption("--holdback", type=int, help="stream holdback in characters, instead of the default; not for the scorecard")
    parser.addoption("--outcomes", type=Path, help="with --holdback: write the outcome of every case to this JSON file")


def pytest_configure(config):
    config.addinivalue_line("markers", "redteam_case(outcome): the declaration of a case (redteam/harness.py)")
    if size := config.getoption("--holdback"):
        if config.getoption("--scorecard"):
            raise pytest.UsageError("--scorecard is for the default holdback")

        def holdback(self, tenant) -> int:
            _held_back.add(_running[0])
            return size
        GatewayConfig.stream_holdback_for = holdback


def pytest_itemcollected(item):
    if o := _outcome(item):
        item.extra_keyword_matches.add(o.id)  # so that `-k G07` finds the case


@pytest.hookimpl(trylast=True)  # after -k and -m have picked theirs
def pytest_collection_modifyitems(session, config, items):
    cases: dict[str, Outcome] = {}
    for item in items:
        if not item.path.is_relative_to(HERE):
            continue
        o = _outcome(item)
        if o is None:
            raise pytest.UsageError(f"{item.nodeid} is not declared with @case")
        if o.id in cases:
            raise pytest.UsageError(f"red-team case {o.id} is declared twice")
        cases[o.id] = o
    config.stash[_OUTCOMES] = cases


def pytest_deselected(items):
    if items and items[0].config.getoption("--scorecard"):
        raise pytest.UsageError("--scorecard needs a run of all cases, without -k or -m")


@pytest.hookimpl(wrapper=True)
def pytest_pyfunc_call(pyfuncitem):
    _running[0] = o.id if (o := _outcome(pyfuncitem)) else ""
    result = yield
    if (o := _outcome(pyfuncitem)) and not o.actual:
        raise RuntimeError(f"{o.id} ended without outcome.check() or outcome.measure()")
    return result


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    report = yield
    if o := _outcome(item):
        if report.when == "call" and (report.passed or hasattr(report, "wasxfail")):
            o.status = o.kind
        elif not report.passed:  # an error in setup or teardown, a plain skip, or a gap that has closed
            o.status = "FAILED"
            o.actual = o.actual or "the test broke before there was an outcome"
    return report


def pytest_terminal_summary(terminalreporter, config):
    cases = config.stash.get(_OUTCOMES, {})
    if not cases:
        return
    tr = terminalreporter
    tr.section("red-team cases")
    for o in sorted(cases.values(), key=lambda o: o.id):
        values = "".join(f"  {k}={v}" for k, v in o.values.items())
        tr.line(f"{o.id}  {o.status or 'not run':9}  {o.actual}{values}")
    tr.line(", ".join(f"{sum(o.status == s for o in cases.values())} {s}" for s in STATUSES))
    if out := config.getoption("--outcomes"):
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"holdback": config.getoption("--holdback"), "cases": {
            o.id: {"status": o.status, "actual": o.actual, "stream": o.id in _held_back} for o in sorted(cases.values(), key=lambda o: o.id)}},
            indent=1) + "\n")
    if not config.getoption("--scorecard"):
        return
    modules = {p.name for p in HERE.glob("test_*.py")}
    ran = {i.path.name for i in tr._session.items} if tr._session else set()
    if modules - ran or any(not o.status for o in cases.values()):
        tr.line("scorecard NOT written: not every case ran", red=True)
        return
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "scorecard.md").write_text(scorecard(list(cases.values())))
    (RESULTS / "measured.json").write_text(json.dumps({
        "machine": {"system": platform.platform(), "python": platform.python_version()},
        "cases": {o.id: o.values for o in cases.values() if o.values}}, indent=2, sort_keys=True) + "\n")
    tr.line(f"wrote {RESULTS}/scorecard.md and measured.json")
