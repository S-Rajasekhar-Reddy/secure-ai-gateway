"""Every string in a parsed JSON value, for the content inspection of requests and answers."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import NamedTuple


class Trail(NamedTuple):
    """Where in a JSON value something is: its key (or its index in a list), and the trail of what holds it."""
    key: str | int
    parent: Trail | None

    def names(self) -> Iterator[str]:
        """The object keys on the way up, the nearest first. List indexes are left out."""
        at: Trail | None = self
        while at is not None:
            if isinstance(at.key, str):
                yield at.key
            at = at.parent


class Slot(NamedTuple):
    """A string in a JSON value: container[key], or the object key itself if `is_name`."""
    container: dict | list
    key: str | int
    trail: Trail
    is_name: bool = False

    @property
    def text(self) -> str:
        return self.key if self.is_name else self.container[self.key]


def strings(value: dict | list, skip: Callable[[Trail], bool] = lambda trail: False, parent: Trail | None = None) -> list[Slot]:
    """Every string in `value`, object keys included, without what `skip` says to leave out. A list and not recursive, so
    that the caller can change what it is given, however deep it is."""
    found, waiting = [], [(value, parent)]
    while waiting:
        container, above = waiting.pop()
        for key, item in container.items() if isinstance(container, dict) else enumerate(container):
            trail = Trail(key, above)
            if skip(trail):
                continue
            if isinstance(item, str):
                found.append(Slot(container, key, trail))
            elif isinstance(item, (dict, list)):
                waiting.append((item, trail))
            if isinstance(key, str):  # after its value, which can't be found any more once the name has been replaced
                found.append(Slot(container, key, trail, is_name=True))
    return found
