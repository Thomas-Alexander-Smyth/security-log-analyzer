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

try:
    with open(LOG_FILE_PATH, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            log_header = LOG_HEADER_PATTERN.search(line)

            if log_header:
                log_entry = log_header.groupdict()
                
                log_message = line[log_header.end():]
                result_ip = LOG_IP_ADDRESS_PATTERN.findall(log_message)

                log_entry["ip_addresses"] = []

                for ip in result_ip:
                    try:
                        ipaddress.IPv4Address(ip)
                        log_entry["ip_addresses"].append(ip)

                    except ValueError:
                        pass

                result_port = LOG_PORT_PATTERN.search(log_message)
                log_entry['port'] = None
  
                if result_port:
                    port = int(result_port.group('port')) 
                    if 1 <= port <= 65535:
                        log_entry['port'] = port 

                print(log_entry)
            else:
                print("Log header not found")

except FileNotFoundError:
    print(f"File not found: {LOG_FILE_PATH}")