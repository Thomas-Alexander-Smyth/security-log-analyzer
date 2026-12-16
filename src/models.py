from dataclasses import dataclass, field
from enum import StrEnum


@dataclass(slots=True)
class LogEntry:
    month: str
    day: str
    time: str
    hostname: str
    service: str
    pid: str
    ip_addresses: list[str] = field(default_factory=list)
    port: int | None = None
    username: str | None = None
    event_type: str = "unknown"


class ParseError(StrEnum):
    INVALID_HEADER = "invalid_header"
    INVALID_TIMESTAMP = "invalid_timestamp"
    INVALID_PID = "invalid_pid"


@dataclass(slots=True, frozen=True)
class ParseResult:
    entry: LogEntry | None = None
    error: ParseError | None = None

    def __post_init__(self) -> None:
        if self.entry is None and self.error is None:
            raise ValueError(
                "ParseResult must contain an entry or an error"
            )

        elif self.entry is not None and self.error is not None:
            raise ValueError(
                "ParseResult cannot contain both an entry and an error"
            )
