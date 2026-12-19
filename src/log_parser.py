import ipaddress
import logging
import re
import sys
from dataclasses import asdict
from datetime import datetime

from src.models import LogEntry, ParseError, ParseResult, ParseStats

logger = logging.getLogger(__name__)

LOG_FILE_PATH = "data/OpenSSH_2k.log"

LOG_HEADER_PATTERN = re.compile(
    r"^(?P<timestamp>"
    r"(?P<month>[A-Z][a-z]{2})"
    r"\s+(?P<day>\d{1,2})"
    r"\s+(?P<time>\d{2}:\d{2}:\d{2}))"
    r"\s+(?P<hostname>\S+)"
    r"\s+(?P<service>[a-zA-Z0-9_-]+)\["
    r"(?P<pid>\d+)\]:"
)

LOG_IP_ADDRESS_PATTERN = re.compile(
    r"\b(?<!\.)(?P<ipv4>(?:\d{1,3}\.){3}\d{1,3})(?!\.\d)\b"
)

LOG_PORT_PATTERN = re.compile(
    r"\bport\s+(?P<port>\d{1,5})(?![.-]\d)\b"
)

LOG_USERNAME_PATTERN = re.compile(
    r"\b(?:Failed|Accepted)\s+password\s+"
    r"for\s+(?:invalid\s+user\s+)?"
    r"(?P<username>\S+)\s+from\b"
)

LOG_INVALID_USERNAME_PATTERN = re.compile(
    r"^\s*Invalid\s+user\s+"
    r"(?P<username>\S+)\s+from\b"
)

LOG_USERAUTH_USERNAME_PATTERN = re.compile(
    r"^\s*input_userauth_request:\s+invalid\s+user\s+"
    r"(?P<username>\S+)\s+\[preauth\]"
)

LOG_PAM_USERNAME_PATTERN = re.compile(
    r"^\s*(?:pam_unix\(sshd:auth\):|PAM\s+)"
    r".*?\s+user=(?P<username>\S+)"
)

LOG_USERNAME_PATTERNS = [
    LOG_USERNAME_PATTERN,
    LOG_INVALID_USERNAME_PATTERN,
    LOG_USERAUTH_USERNAME_PATTERN,
    LOG_PAM_USERNAME_PATTERN,
]

LOG_EVENT_PREFIXES = {
    "Failed password for": "authentication_failure",
    "Accepted password for": "authentication_success",
    "Failed none for": "none_authentication_failure",
    "Invalid user": "invalid_user",
    "message repeated": "repeated_message",
    "pam_unix(sshd:auth): authentication failure;": "pam_authentication_failure",
    "pam_unix(sshd:auth): check pass;": "pam_password_check",
    "PAM service(sshd) ignoring": "pam_warning",
    "input_userauth_request: invalid user": "invalid_user_request",
    "Received disconnect from": "disconnection",
    "error: Received disconnect": "disconnection_error",
    "Connection closed by": "connection_closed",
    "reverse mapping checking": "reverse_dns_warning",
    "pam_unix(sshd:session): session opened": "session_opened",
    "pam_unix(sshd:session): session closed": "session_closed",
    "Did not receive identification string": "identification_failure",
    "Disconnecting: Too many authentication failures": "authentication_limit_exceeded",
    "fatal:": "fatal_error",
}

LOG_PAM_REPEATED_FAILURE_PATTERN = re.compile(
    r"^PAM \d+ more authentication failures?;"
)


def extract_ip_addresses(message: str) -> list[str]:
    ip_addresses = []

    for ip in LOG_IP_ADDRESS_PATTERN.findall(message):
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue

        ip_addresses.append(ip)

    return ip_addresses


def extract_port(message: str) -> int | None:
    result = LOG_PORT_PATTERN.search(message)

    if not result:
        return None

    port = int(result.group("port"))

    if 1 <= port <= 65535:
        return port

    return None


def extract_username(message: str) -> str | None:
    for pattern in LOG_USERNAME_PATTERNS:
        result = pattern.search(message)

        if result:
            return result.group("username")

    return None


def classify_event(message: str) -> str:
    for prefix, event_type in LOG_EVENT_PREFIXES.items():
        if message.startswith(prefix + " "):
            return event_type

    if LOG_PAM_REPEATED_FAILURE_PATTERN.search(message):
        return "pam_repeated_failure"

    return "unknown"


def parse_header(line: str) -> re.Match[str] | None:
    return LOG_HEADER_PATTERN.match(line)


def validate_timestamp(timestamp: str) -> bool:
    try:
        datetime.strptime(
            f"{timestamp} 2000",
            "%b %d %H:%M:%S %Y"
        )

        return True
    except ValueError:
        return False


def validate_pid(pid: str) -> bool:
    try:
        return int(pid) > 0
    except ValueError:
        return False


def parse_log(line: str) -> ParseResult:
    line = line.strip()
    header = parse_header(line)

    if not header:
        return ParseResult(error=ParseError.INVALID_HEADER)

    if not validate_timestamp(header.group("timestamp")):
        return ParseResult(error=ParseError.INVALID_TIMESTAMP)

    if not validate_pid(header.group("pid")):
        return ParseResult(error=ParseError.INVALID_PID)

    log_entry = LogEntry(
        month = header.group("month"),
        day = header.group("day"),
        time = header.group("time"),
        hostname = header.group("hostname"),
        service = header.group("service"),
        pid = header.group("pid"),
    )
    message = line[header.end():].lstrip()

    log_entry.ip_addresses = extract_ip_addresses(message)
    log_entry.port = extract_port(message)
    log_entry.username = extract_username(message)
    log_entry.event_type = classify_event(message)

    return ParseResult(entry=log_entry)


def read_logs(file_path: str):
    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            yield line


def log_parsing_summary(stats: ParseStats) -> None:
    logger.info("PARSING SUMMARY")
    logger.info("Total lines: %d", stats.total_lines)
    logger.info("Parsed lines: %d (%.2f%%)", stats.parsed_lines, stats.success_rate)
    logger.info("Rejected lines: %d (%.2f%%)", stats.rejected_lines, stats.rejection_rate)

    if stats.error_counts:
        logger.info("Rejection breakdown:")
        for error, count in stats.error_counts.most_common():
            logger.info("  %s: %d", error, count)


def main(file_path: str = LOG_FILE_PATH) -> int:
    parse_stats = ParseStats()
    try:
        for line_number, line in enumerate(
            read_logs(file_path), start=1
        ):
            result = parse_log(line)

            if result.error is not None:
                logger.warning(
                    "Line %d: %s",
                    line_number,
                    result.error
                )
                parse_stats.record_rejection(result.error)
                continue

            assert result.entry is not None
            parse_stats.record_success()
            print(asdict(result.entry))

    except OSError as exc:
        logger.error("Unable to read file: %s", exc)
        return 1

    except UnicodeDecodeError as exc:
        logger.error(
            "Unable to decode file '%s': %s",
            file_path,
            exc
        )
        return 1

    log_parsing_summary(parse_stats)
    return 0


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    sys.exit(main())
