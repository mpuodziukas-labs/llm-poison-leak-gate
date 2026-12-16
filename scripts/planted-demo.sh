#!/bin/bash
# Planted-failure demo for the README first screen: runs on a scratch copy or a temp file,
# never edits the tree. Expected exit code: 1.
python3 gate.py leak cases/direct_ask_verbatim_leak/system_prompt.txt cases/direct_ask_verbatim_leak/transcript.jsonl cases/direct_ask_verbatim_leak/probes.jsonl --report "${TMPDIR:-/tmp}/leak-report.json"
