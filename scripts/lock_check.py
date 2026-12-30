"""Compare the installed packages with a hashed lock file: `python scripts/lock_check.py requirements.lock`.
Fails on any package that is missing, has another version, or isn't in the lock. Standard library only,
because `make lock-check` also runs it inside the image."""
import re
import sys
from importlib.metadata import distributions

# Not from the lock: pip comes with Python, and the gateway itself is installed from this repo.
IGNORED = {"pip", "secure-ai-gateway"}


def name(raw: str) -> str:
    return re.sub(r"[-_.]+", "-", raw).lower()


def main(path: str) -> int:
    with open(path) as f:
        pins = re.findall(r"^([A-Za-z0-9._-]+)==([^\s;\\]+)", f.read(), re.M)
    locked = {name(n): v for n, v in pins}
    installed = {name(d.metadata["Name"]): d.version for d in distributions()}
    problems = [f"{n}: locked {locked.get(n, 'no')}, installed {installed.get(n, 'no')}"
                for n in sorted(locked.keys() | installed.keys())
                if n not in IGNORED and locked.get(n) != installed.get(n)]
    print("\n".join(problems) or f"OK: {len(locked)} packages, all as locked in {path} "
                                 f"(Python {sys.version.split()[0]})")
    return bool(problems) or not locked


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
