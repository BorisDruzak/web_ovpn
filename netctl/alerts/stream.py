"""Stream only the alert feed via the operator's existing SSH connection."""

import json
import time
from pathlib import Path


def main():
    feed = Path("/var/lib/network-alerts/feed.json")
    previous = None
    while True:
        try:
            data = json.loads(feed.read_bytes())
            last = data["events"][-1]["id"] if data["events"] else "-"
            if previous == last:
                data = {"heartbeat": data["heartbeat"]}
            previous = last
        except (OSError, ValueError, KeyError):
            data = {"heartbeat": 0}
            previous = None
        print(json.dumps(data), flush=True)
        time.sleep(4)


if __name__ == "__main__":
    main()
