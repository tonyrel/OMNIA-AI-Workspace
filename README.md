# OMNIA AI Workspace

Personal multi-AI coding workspace (FastAPI, SQLite local / PostgreSQL VPS). **Status: Phase 1 in progress. Not usable yet.**

## What exists today
Pure-Python security building blocks under `app/core/` with unit tests. There is no web app, database or installer yet.

## Run the tests
```
python -m unittest discover -s tests -t .
```
Requires Python 3.12+ and the `cryptography` package. (The final runtime will be pinned in step 1.1.)

## Rules this project follows
Original uploads are never modified; no feature is claimed verified without a test run; see `CHANGELOG.md`
for what has actually been tested.
