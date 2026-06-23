#!/usr/bin/env python3
import os
import subprocess
import sys
import tempfile

QUERIES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "queries")
JOURNALD_UNIT = "igloo-server"

# queries included in the default overview (in display order)
OVERVIEW = [
    ("summary",      "Latest summary gauges"),
    ("warnings",     "WARN / ERROR log lines"),
    ("rcode_errors", "Non-synthetic requests with rcode != No Error"),
    ("requests",     "Non-synthetic completed requests"),
]


def fetch_journald(tmp):
    result = subprocess.run(
        ["journalctl", "-u", JOURNALD_UNIT, "--output=json"],
        capture_output=True, text=True,
    )
    tmp.write(result.stdout.encode())
    tmp.flush()
    return tmp.name


def run_query(name, logfile):
    sql = os.path.join(QUERIES_DIR, f"{name}.sql")
    result = subprocess.run(
        ["lnav", "-n", "-c", f";.read {sql}", logfile],
        capture_output=True, text=True,
    )
    return result.stdout.rstrip()


def overview(logfile):
    for name, title in OVERVIEW:
        print(f"\n{'─' * 4} {title} {'─' * (40 - len(title))}")
        output = run_query(name, logfile)
        lines = output.split("\n")
        header_lines = 1 if lines else 0
        # lnav sometimes emits a divider row right after the header
        if len(lines) >= 2 and lines[1] and set(lines[1].replace(" ", "")) <= set("─-=│|+"):
            header_lines = 2
        data_lines = [ln for ln in lines[header_lines:] if ln.strip()]
        if len(data_lines) > 10:
            print("\n".join(lines[:header_lines]))
            print("\n".join(data_lines[-10:]))
            print(f"({len(data_lines)} total rows, run `logs {name}` for full output)")
        else:
            print(output)


def available_queries():
    return sorted(f[:-4] for f in os.listdir(QUERIES_DIR) if f.endswith(".sql"))


def run(logfile, query):
    if query:
        print(run_query(query, logfile))
    else:
        overview(logfile)


def main():
    args = sys.argv[1:]

    # first arg is a logfile if it exists on disk, otherwise it's a query name
    if args and os.path.exists(args[0]):
        logfile = args[0]
        query = args[1] if len(args) > 1 else None
        if query and not os.path.exists(os.path.join(QUERIES_DIR, f"{query}.sql")):
            print(f"unknown query: {query}", file=sys.stderr)
            print(f"available: {' '.join(available_queries())}", file=sys.stderr)
            sys.exit(1)
        run(logfile, query)
    else:
        query = args[0] if args else None
        if query and not os.path.exists(os.path.join(QUERIES_DIR, f"{query}.sql")):
            print(f"unknown query: {query}", file=sys.stderr)
            print(f"available: {' '.join(available_queries())}", file=sys.stderr)
            sys.exit(1)
        with tempfile.NamedTemporaryFile(suffix=".log") as tmp:
            run(fetch_journald(tmp), query)


if __name__ == "__main__":
    main()
