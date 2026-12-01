"""Usage: python -m triage_agent alerts/alert_encoded_powershell.json [--backend anthropic] [--trace]"""
import argparse
import json
from pathlib import Path

from .agent import AnthropicBackend, MockBackend, triage

parser = argparse.ArgumentParser(prog="triage_agent")
parser.add_argument("alert", nargs="+", help="alert JSON file(s)")
parser.add_argument("--backend", choices=["mock", "anthropic"], default="mock")
parser.add_argument("--model", help="model name for the anthropic backend")
parser.add_argument("--trace", action="store_true", help="print the tool calls")
args = parser.parse_args()

backend = AnthropicBackend(model=args.model) if args.backend == "anthropic" else MockBackend()
for path in args.alert:
    calls = []
    report = triage(json.loads(Path(path).read_text(encoding="utf-8")), backend, trace=calls)
    if args.trace:
        for c in calls:
            print(f"  -> {c['tool']}({json.dumps(c['input'], ensure_ascii=False)[:90]})")
    print(report.model_dump_json(indent=2))
