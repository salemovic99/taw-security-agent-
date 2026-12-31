"""Load test of the development environment. Runs inside the backend container:

    docker compose exec -T backend python - --users 20 --seconds 60 < scripts/load_test.py

It only reads, signs in as synthetic users, and only ever calls the backend in its own container.
Ends with an error if a request failed or an answer was too slow.
"""

import argparse
import sys
import threading
import time
from collections import defaultdict

import httpx

BACKEND = "http://127.0.0.1:8000/api/v1"
PEOPLE = ("administrator", "it.manager", "auditor")
# Path and the limit in milliseconds for 95 of 100 answers. The limits are a proposal: see Q18 in docs/decisions.md.
REQUESTS = [
    ("/auth/me", 500),
    ("/dashboard", 3000),
    ("/assets?limit=25&offset=500", 1000),
    ("/assets?q=device%2001", 1000),
    ("/findings?status=open", 1000),
    ("/remediation-tasks", 1000),
    ("/security-evaluations", 1000),
    ("/search?q=load", 2000),
    ("/notifications/unread-count", 500),
]


def act(number: int, end: float, times: dict[str, list[float]], errors: list[str]) -> None:
    with httpx.Client(timeout=30) as client:
        try:
            email = f"{PEOPLE[number % len(PEOPLE)]}@example.test"
            client.post(f"{BACKEND}/auth/dev-login", json={"email": email}).raise_for_status()
            step = number
            while time.monotonic() < end:
                path, _ = REQUESTS[step % len(REQUESTS)]
                start = time.monotonic()
                response = client.get(BACKEND + path)
                times[path].append((time.monotonic() - start) * 1000)
                if response.status_code != 200:
                    errors.append(f"{path}: {response.status_code}")
                step += 1
                time.sleep(0.5)  # people read before they click again
        except httpx.HTTPError as exc:
            errors.append(f"User {number}: {type(exc).__name__}")


def percentile(values: list[float], share: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * share))]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--users", type=int, default=20)
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args()
    if httpx.get(f"{BACKEND}/auth/config", timeout=10).json()["mode"] != "dev":
        sys.exit("This test only runs in the development environment.")

    times: dict[str, list[float]] = defaultdict(list)
    errors: list[str] = []
    end = time.monotonic() + args.seconds
    threads = [threading.Thread(target=act, args=(n, end, times, errors)) for n in range(args.users)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    slow = False
    print(f"{'Request':32}{'Count':>7}{'Median':>9}{'95 %':>9}{'Limit':>9}  (milliseconds)")
    for path, limit in REQUESTS:
        values = times.get(path)
        if not values:
            print(f"{path:32}{0:>7}")
            slow = True
            continue
        high = percentile(values, 0.95)
        slow = slow or high > limit
        mark = "  too slow" if high > limit else ""
        print(f"{path:32}{len(values):>7}{percentile(values, 0.5):>9.0f}{high:>9.0f}{limit:>9}{mark}")
    print(f"Errors: {len(errors)}")
    for error in sorted(set(errors))[:10]:
        print(f"  {error}")
    sys.exit(1 if slow or errors else 0)


main()
