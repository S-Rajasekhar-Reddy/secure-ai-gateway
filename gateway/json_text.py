"""Every string in a parsed JSON value, for the content inspection of requests and answers."""
from __future__ import annotations

from collections.abc import Callable, Container
from typing import NamedTuple

_PATH = 6  # how many keys from the top a slot remembers: enough for messages[0].tool_calls[0].function.arguments


class Slot(NamedTuple):
    """A string in a JSON value: container[key], or the object key itself if `is_name`. With `numbers`, also a number."""
    container: dict | list
    key: str | int
    path: tuple[str | int, ...]  # from the top down, at most _PATH keys and list indexes
    noted: bool                  # it is in, or below, one of the `notes` fields
    is_name: bool = False

    @property
    def text(self) -> str:
        return self.key if self.is_name else str(self.container[self.key])


def strings(value: dict | list, skip: Callable[[tuple, str | int], bool] = lambda path, key: False,
            notes: Container[str | int] = (), numbers: bool = False) -> list[Slot]:
    """Every string in `value`, object keys included, except what `skip(path of the container, key)` leaves out. `notes` are
    names of fields to mark, unless they are the name of a property in a JSON schema. A list, so that the caller can change
    what it is given. The time doesn't depend on how deep the value is."""
    found, waiting = [], [(value, (), False, None)]
    while waiting:
        container, above, noted_above, name = waiting.pop()
        for key, item in container.items() if isinstance(container, dict) else enumerate(container):
            if skip(above, key):
                continue
            path = (*above, key) if len(above) < _PATH else above
            noted = noted_above or key in notes and name != "properties"
            if isinstance(item, str) or numbers and type(item) is int and abs(item) >= 10**9:
                found.append(Slot(container, key, path, noted))
            elif isinstance(item, (dict, list)):
                waiting.append((item, path, noted, key))
            if isinstance(key, str):  # after its value, which can't be found any more once the name has been replaced
                found.append(Slot(container, key, path, noted, is_name=True))
    return found
