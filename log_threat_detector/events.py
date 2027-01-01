"""The normalised event every parser produces."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class Outcome(str, Enum):
    SUCCESS = "success"
    FAILURE = "failure"


@dataclass(frozen=True)
class AuthEvent:
    """One authentication attempt, whatever format it arrived in."""

    timestamp: datetime
    user: str
    source_ip: str
    outcome: Outcome
    method: str = ""
    host: str = ""
    port: int | None = None
    raw: str = field(default="", compare=False, repr=False)

    @property
    def is_failure(self) -> bool:
        return self.outcome is Outcome.FAILURE

    @property
    def is_success(self) -> bool:
        return self.outcome is Outcome.SUCCESS

    def short(self) -> str:
        return "%s %s@%s %s" % (
            self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            self.user,
            self.source_ip,
            self.outcome.value,
        )
