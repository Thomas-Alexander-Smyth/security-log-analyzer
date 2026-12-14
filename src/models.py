from dataclasses import dataclass, field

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

