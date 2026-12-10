
LOG_FILE_PATH = "data/OpenSSH_2k.log"

failed_password_count = 0
accepted_password_count = 0
invalid_user_count = 0
total_log_count = 0
connection_closed_count = 0
received_disconnect_count = 0

try:
    with open(LOG_FILE_PATH, "r", encoding="utf-8") as file:
        for line in file:
            total_log_count += 1
            lowercase_line = line.lower()

            if "failed password" in lowercase_line:
                failed_password_count += 1

            if "accepted password" in lowercase_line:
                accepted_password_count += 1

            if "Invalid user" in line:
                invalid_user_count += 1

            if "connection closed" in lowercase_line:
                connection_closed_count += 1

            if "received disconnect" in lowercase_line:
                received_disconnect_count += 1

    print("=" * 40)
    print("SECURITY LOG ANALYZER")
    print("=" * 40)

    print(f"Total log entries      : {total_log_count}")
    print(f"Failed passwords       : {failed_password_count}")
    print(f"Accepted passwords     : {accepted_password_count}")
    print(f"Invalid user messages  : {invalid_user_count}")
    print(f"Connections closed     : {connection_closed_count}")
    print(f"Received disconnects   : {received_disconnect_count}")

    print("=" * 40)

except FileNotFoundError:
    print(f"File not found: {LOG_FILE_PATH}")
