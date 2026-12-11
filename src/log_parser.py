import re
import ipaddress

LOG_FILE_PATH = "data/OpenSSH_2k.log"

LOG_HEADER_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})"
    r"\s+(?P<day>\d{1,2})"
    r"\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r"\s+(?P<hostname>\S+)"
    r"\s+(?P<service>[a-zA-Z0-9_-]+)\["
    r"(?P<pid>\d+)\]:"
)

LOG_IP_ADDRESS_PATTERN = re.compile(
    r"\b(?P<ipv4>(?:\d{1,3}\.){3}\d{1,3})\b"
)

LOG_PORT_PATTERN = re.compile(
    r"\bport\s+(?P<port>\d{1,5})\b"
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
    LOG_PAM_USERNAME_PATTERN
]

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

def parse_header(line: str) -> re.Match[str] | None:
    return LOG_HEADER_PATTERN.match(line)

def parse_log(line: str) -> dict | None:
    line = line.strip()
    header = parse_header(line)

    if not header:
        return None

    log_entry = header.groupdict()
    message = line[header.end():].lstrip()

    log_entry["ip_addresses"] = extract_ip_addresses(message)
    log_entry["port"] = extract_port(message)
    log_entry["username"] = extract_username(message)

    return log_entry

def read_logs(file_path: str):
    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            yield line

def main(file_path: str = LOG_FILE_PATH) -> None:
    try:
        for line in read_logs(file_path):
            log_entry = parse_log(line)

            if log_entry is None:
                print("Log header not found")
                continue

            print(log_entry)

    except FileNotFoundError:
        print(f"File not found: {file_path}")

if __name__ == "__main__":
    main()