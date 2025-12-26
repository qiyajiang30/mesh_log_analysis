import sys
import re
from collections import defaultdict
from datetime import datetime


def analyze_log_file_final(file_path):
    # --- Regex Definitions ---
    header_regex = re.compile(r"^\[(.*?)\]# (SEND|RECV) ASCII>$")
    send_payload_regex = re.compile(
        r"^AT\+MESHSEND=([^,]+),16,68[a-zA-Z0-9]{12}681104([a-zA-Z0-9]{8})"
    )
    # Captures: 1=ttl, 2=node_addr, 3=645_addr, 4=data_id
    complete_recv_data_regex = re.compile(
        r"^\+MESHDATA:\s*(\d+),([^,]+),\d+,.*?(?:FEFEFEFE)?68([a-fA-F0-9]{12})6891[0-9a-fA-F]{2}([a-zA-Z0-9]{8})"
    )
    # Captures: 1=node_addr, 2=645_addr (6 chars)
    incomplete_recv_data_regex = re.compile(
        r"^\+MESHDATA:\s*\d+,([^,]+),\d+,.*?(?:FEFEFEFE)?68([a-fA-F0-9]{6})(?!6891)"
    )
    # OK response line
    ok_line_regex = re.compile(r"^OK$")

    try:
        with open(file_path, "r", encoding="utf-8-sig") as f:
            lines = f.readlines()
    except Exception as e:
        print(f"Error reading file: {e}")
        return

    # --- Pass 1: Flatten and Process Events Sequentially ---
    events = []  # This will store all parsed events in sequence

    current_header_ts = None
    current_header_type = None

    for i, line in enumerate(lines):
        line_stripped = line.strip()
        if not line_stripped:
            continue

        header_match = header_regex.search(line_stripped)
        if header_match:
            try:
                current_header_ts = datetime.strptime(
                    header_match.group(1), "%Y-%m-%d %H:%M:%S.%f"
                )
                current_header_type = header_match.group(2)
            except ValueError:
                current_header_ts = None
                current_header_type = None
            continue

        if current_header_ts and current_header_type:
            if current_header_type == "SEND":
                send_match = send_payload_regex.search(line_stripped)
                if send_match:
                    target_id, data_id = send_match.groups()
                    events.append(
                        {
                            "type": "SEND",
                            "ts": current_header_ts,
                            "target_id": target_id,
                            "data_id": data_id.upper(),
                        }
                    )
            elif current_header_type == "RECV":
                # For RECV, we need the raw line to classify later
                events.append(
                    {"type": "RECV", "ts": current_header_ts, "line": line_stripped}
                )

            # Reset header info after processing payload
            current_header_ts = None
            current_header_type = None

    # --- Pass 2: Analysis (Transactional Logic) ---
    processed_sends = []  # Final list of send events with their determined status
    target_to_addr, addr_to_target = {}, {}  # Mapping between target_id and 645_address

    i = 0
    while i < len(events):
        event = events[i]

        if event["type"] == "SEND":
            current_send_event = event.copy()  # Make a copy to add status/latency

            # Look for the next RECV event or another SEND event
            found_response = False
            for j in range(i + 1, len(events)):
                next_event = events[j]

                if next_event["type"] == "SEND":
                    # Hit next SEND before a reply, so current_send_event is No Reply
                    break

                if next_event["type"] == "RECV":
                    # Check if it's an OK response (to ignore)
                    if ok_line_regex.search(next_event["line"]):
                        # This is an OK for the current SEND. We should wait for +MESHDATA
                        continue

                    # If it's not OK, check if it's +MESHDATA
                    complete_data_match = complete_recv_data_regex.search(
                        next_event["line"]
                    )
                    incomplete_data_match = incomplete_recv_data_regex.search(
                        next_event["line"]
                    )

                    if complete_data_match or incomplete_data_match:
                        # This RECV is a data response
                        current_send_event["response_ts"] = next_event["ts"]
                        if current_send_event["response_ts"] > current_send_event["ts"]:
                            current_send_event["latency"] = (
                                current_send_event["response_ts"]
                                - current_send_event["ts"]
                            ).total_seconds()

                        # Extract 645_addr and update mappings from complete responses
                        if complete_data_match:
                            ttl_str, node_addr_str, addr_raw, _ = (
                                complete_data_match.groups()
                            )  # ttl, node_addr, 645_addr, data_id
                            addr = "".join(
                                reversed(
                                    [
                                        addr_raw[k : k + 2]
                                        for k in range(0, len(addr_raw), 2)
                                    ]
                                )
                            )
                            if current_send_event["target_id"] not in target_to_addr:
                                target_to_addr[current_send_event["target_id"]] = addr
                                addr_to_target[addr] = current_send_event["target_id"]

                            current_send_event["status"] = "complete"
                            current_send_event["ttl"] = int(ttl_str)
                        elif incomplete_data_match:
                            current_send_event["status"] = "incomplete"

                        found_response = True
                        break  # Stop looking for this send's reply

            if not found_response:
                current_send_event["status"] = "unanswered"

            processed_sends.append(current_send_event)

        i += 1

    # --- Reporting ---
    print("--- Main Statistics (Transactional Logic) ---")
    header = (
        f"{'Target ID':<10} | {'645 Address':<15} | {'Sent':<6} | {'Complete':<8} | {'Incomplete':<10} | {'No Reply':<8} | {'Loss %':<8} | "
        f"{'Avg TTL':<10} | {'Avg Latency(s)':<15} | {'Min Latency(s)':<15} | {'Max Latency(s)':<15}"
    )
    print(header)
    print(
        f"{'-' * 10} | {'-' * 15} | {'-' * 6} | {'-' * 8} | {'-' * 10} | {'-' * 8} | {'-' * 8} | {'-' * 10} | {'-' * 15} | {'-' * 15} | {'-' * 15}"
    )

    final_stats = defaultdict(
        lambda: {
            "sent": 0,
            "complete": 0,
            "incomplete": 0,
            "no_reply": 0,
            "latencies": [],
            "ttls": [],
        }
    )

    for s_event in processed_sends:
        final_stats[s_event["target_id"]]["sent"] += 1

        status_category = s_event["status"]
        if status_category == "unanswered":
            status_category = "no_reply"
        final_stats[s_event["target_id"]][status_category] += 1

        if s_event["status"] == "complete" and s_event["latency"] is not None:
            final_stats[s_event["target_id"]]["latencies"].append(s_event["latency"])
            final_stats[s_event["target_id"]]["ttls"].append(s_event["ttl"])

    def sort_key(target_id):
        try:
            return int(target_id, 16)
        except (ValueError, TypeError):
            return target_id  # Keep non-hex strings as is for comparison

    for target_id in sorted(final_stats.keys(), key=sort_key):
        stats = final_stats[target_id]
        addr = target_to_addr.get(target_id, "N/A")

        sent = stats["sent"]
        complete = stats["complete"]
        incomplete = stats["incomplete"]
        no_reply = stats["no_reply"]

        loss_percent = ((incomplete + no_reply) / sent * 100) if sent > 0 else 0

        latencies = stats["latencies"]
        avg_latency = sum(latencies) / len(latencies) if latencies else 0
        min_latency = min(latencies) if latencies else 0
        max_latency = max(latencies) if latencies else 0

        ttls = stats["ttls"]
        avg_ttl = sum(ttls) / len(ttls) if ttls else 0

        print(
            f"{target_id:<10} | {addr:<15} | {sent:<6} | {complete:<8} | {incomplete:<10} | {no_reply:<8} | {loss_percent:<7.2f}% | "
            f"{avg_ttl:<9.2f} | {avg_latency:<15.2f} | {min_latency:<15.2f} | {max_latency:<15.2f}"
        )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python log_analysis.py <path_to_log_file>")
        sys.exit(1)

    log_file = sys.argv[1]
    analyze_log_file_final(log_file)
