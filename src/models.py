from collections import Counter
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


@dataclass(slots=True)
class ParseStats:
    total_lines: int = 0
    parsed_lines: int = 0
    rejected_lines: int = 0
    error_counts: Counter[ParseError] = field(default_factory=Counter)

    def record_success(self) -> None:
        self.total_lines += 1
        self.parsed_lines += 1

    def record_rejection(self, error: ParseError) -> None:
        self.total_lines += 1
        self.rejected_lines += 1
        self.error_counts[error] += 1

    @property
    def success_rate(self) -> float:
        if self.total_lines == 0:
            return 0.0

        return self.parsed_lines / self.total_lines * 100

    @property
    def rejection_rate(self) -> float:
        if self.total_lines == 0:
            return 0.0

        return self.rejected_lines / self.total_lines * 100


@dataclass(slots=True)
class AnalysisStats:
    total_events: int = 0
    event_counts: Counter[str] = field(default_factory=Counter)
    ip_counts: Counter[str] = field(default_factory=Counter)
    username_counts: Counter[str] = field(default_factory=Counter)

    def record_event(self, entry: LogEntry) -> None:
        self.total_events += 1
        self.event_counts[entry.event_type] += 1

        for ip in entry.ip_addresses:
            self.ip_counts[ip] += 1

        if entry.username:
            self.username_counts[entry.username] += 1

    @property
    def authentication_successes(self) -> int:
        return self.event_counts["authentication_success"]

    @property
    def authentication_failures(self) -> int:
        return self.event_counts["authentication_failure"]

    @property
    def authentication_attempts(self) -> int:
        return self.authentication_successes + self.authentication_failures

    @property
    def authentication_success_rate(self) -> float:
        if self.authentication_attempts == 0:
            return 0.0

        return self.authentication_successes / self.authentication_attempts * 100

    @property
    def authentication_failure_rate(self) -> float:
        if self.authentication_attempts == 0:
            return 0.0

        return self.authentication_failures / self.authentication_attempts * 100

    @property
    def total_ip_occurrences(self) -> int:
        return self.ip_counts.total()

    @property
    def unique_ip_addresses(self) -> int:
        return len(self.ip_counts)

    @property
    def total_username_occurrences(self) -> int:
        return self.username_counts.total()

    @property
    def unique_usernames(self) -> int:
        return len(self.username_counts)
