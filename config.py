"""System-wide model selection.

Every agent (recon, specialists, bounty, report, writeup) uses MODEL, so the whole
system runs on one model. Override it per run with the CTF_MODEL env var, e.g.:
    CTF_MODEL=claude-sonnet-5-6 ./.venv/bin/python run.py ...

The default is Claude Opus 5.6. The benchmark numbers in README.md and docs/ were
measured before this change, when the default was Claude Opus 4.8.
"""
import os

MODEL = os.getenv("CTF_MODEL", "claude-opus-5-6")
