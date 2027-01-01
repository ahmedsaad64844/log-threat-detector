"""Sliding window helper shared by the rules."""

from __future__ import annotations

from datetime import timedelta


def largest_window(items, width: timedelta) -> list:
    """Return the longest run of time-ordered ``items`` inside ``width``.

    ``items`` must already be sorted by timestamp. An empty or single-element
    input is returned unchanged.
    """

    if len(items) <= 1:
        return list(items)

    best_start = 0
    best_end = 0
    end = 0
    for start in range(len(items)):
        if end < start:
            end = start
        while end + 1 < len(items) and items[end + 1].timestamp - items[start].timestamp <= width:
            end += 1
        if end - start > best_end - best_start:
            best_start, best_end = start, end
    return list(items[best_start: best_end + 1])
