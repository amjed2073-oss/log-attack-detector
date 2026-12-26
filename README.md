# Log Attack Detector

A small Python tool that reads login logs and flags suspicious activity.

## What it detects
- BRUTE_FORCE: 5 failed logins from one IP within 5 minutes
- POSSIBLE_BREACH: a successful login right after those failures

## Log format
    2026-01-01T10:00:00 FAIL sara 10.0.0.5

## Usage
    python detector.py auth.log

## Tests
    pip install pytest
    python -m pytest
