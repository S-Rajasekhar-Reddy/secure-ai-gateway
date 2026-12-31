"""For scripts/k3s-demo.sh: one trace from Tempo as an indented list, or the link that shows it in Grafana.

    TEMPO_URL=http://localhost:13200 python scripts/demo_trace.py TRACE_ID
    python scripts/demo_trace.py --link TRACE_ID http://localhost:13000
"""
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from trace_check import FIND_TIMEOUT_S, complete, spans_of


def tree(spans: list[dict]) -> list[str]:
    """One line per span, children under their parent, in the order they started."""
    ids = {s["id"] for s in spans}
    lines = []

    def add(parent: str | None, depth: int) -> None:
        for s in sorted(spans, key=lambda s: s["start"]):
            if (s["parent"] if s["parent"] in ids else None) == parent:
                lines.append(f"{'  ' * depth + s['name']:<28}{(s['end'] - s['start']) / 1e6:>9.1f} ms   {s['service']}")
                add(s["id"], depth + 1)
    add(None, 0)
    return lines


def link(trace_id: str, grafana: str) -> str:
    """Grafana's Explore page with the trace, in the data source of deploy/observability/grafana-datasource-tempo.yaml."""
    query = {"refId": "A", "datasource": {"type": "tempo", "uid": "tempo"}, "queryType": "traceql", "query": trace_id}
    panes = {"a": {"datasource": "tempo", "queries": [query], "range": {"from": "now-1h", "to": "now"}}}
    return f"{grafana}/explore?" + urllib.parse.urlencode({"schemaVersion": 1, "panes": json.dumps(panes, separators=(",", ":")), "orgId": 1})


def main(argv: list[str]) -> int:
    if argv[0] == "--link":
        print(link(*argv[1:]))
        return 0
    spans, end = [], time.monotonic() + FIND_TIMEOUT_S
    while not complete(spans):
        if time.monotonic() > end:
            print(f"trace {argv[0]} isn't complete in Tempo after {FIND_TIMEOUT_S} s")
            return 1
        try:
            with urllib.request.urlopen(f"{os.environ['TEMPO_URL']}/api/v2/traces/{argv[0]}", timeout=5) as r:
                spans = spans_of(json.load(r))
        except urllib.error.HTTPError:  # 404: not there yet
            pass
        if not complete(spans):
            time.sleep(0.5)
    print("\n".join(tree(spans)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
