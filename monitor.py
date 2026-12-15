
import requests

# URL where our FastAPI application exposes its real metrics.
METRICS_URL = "http://127.0.0.1:8000/metrics"


def check_for_errors():
    # Fetch the latest metrics from the running application.
    response = requests.get(METRICS_URL, timeout=5)

    # Stop if the application cannot provide its metrics.
    response.raise_for_status()

    # Read the metrics as text, one line at a time.
    metrics_lines = response.text.splitlines()

    # Keep track of actual HTTP 500 responses found in the metrics.
    failed_requests = []

    for line in metrics_lines:
        # Ignore comments and metric descriptions.
        if line.startswith("#"):
            continue

        # Find request counters whose recorded status is HTTP 500.
        if (
            line.startswith("http_requests_total{")
            and 'status="500"' in line
        ):
            # Save the actual metric line as evidence.
            failed_requests.append(line)

    # Report what the application metrics actually show.
    if failed_requests:
        print("ALERT: HTTP 500 responses have been recorded.")

        # Display the matching metrics as evidence.
        for metric in failed_requests:
            print(metric)
    else:
        # No HTTP 500 responses were found in the current metrics.
        print("No HTTP 500 responses found in the metrics.")


if __name__ == "__main__":
    # Run one check against the application's current metrics.
    check_for_errors()
