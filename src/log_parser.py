import re

LOG_FILE_PATH = "data/OpenSSH_2k.log"

LOG_HEADER_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})"
    r"\s+(?P<day>\d{1,2})"
    r"\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r"\s+(?P<hostname>\S+)"
    r"\s+(?P<service>[a-zA-Z0-9_-]+)\["
    r"(?P<pid>\d+)\]:"
)

try:
    with open(LOG_FILE_PATH, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            log_header = LOG_HEADER_PATTERN.search(line)

            if log_header:
                log_entry = log_header.groupdict()
                print(log_entry)
            else:
                print("Log header not found")

except FileNotFoundError:
    print(f"File not found: {LOG_FILE_PATH}")