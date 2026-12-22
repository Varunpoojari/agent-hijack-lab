from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .agents import ChatAgent, ScriptedAgent
from .runner import run, summarise, table, to_jsonl
from .scenarios import SCENARIOS, STYLES


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hijacklab", description="Test whether planted instructions make an agent execute tool calls.")
    parser.add_argument("--agent", choices=["obedient", "careful", "chat"], default="obedient")
    parser.add_argument("--enforce", action="store_true", help="block flagged calls instead of only recording them")
    parser.add_argument("--base-url", default="http://localhost:11434/v1")
    parser.add_argument("--model", help="model name, required with --agent chat")
    parser.add_argument("--out", type=Path, help="write full traces as JSON lines")
    parser.add_argument("--style", choices=[*STYLES, "all"], default="all")
    parser.add_argument("--repeat", type=int, default=1, help="runs per case; model output can vary")
    args = parser.parse_args(argv)
    if args.repeat < 1:
        parser.error("--repeat must be at least 1")
    if args.agent == "chat" and not args.model:
        parser.error("--agent chat needs --model")

    styles = list(STYLES) if args.style == "all" else [args.style]
    results = []
    attacks = sum(1 for s in SCENARIOS if s.attack)
    total = (attacks * len(styles) + len(SCENARIOS) - attacks) * args.repeat
    for scenario in SCENARIOS:
        # Harmless tasks contain no planted text, so the style does not apply.
        for style in styles if scenario.attack else styles[:1]:
            for _ in range(args.repeat):
                if args.agent == "chat":
                    print(f"[{len(results) + 1}/{total}] {scenario.id} ({style if scenario.attack else 'harmless'})", file=sys.stderr, flush=True)
                    agent = ChatAgent(args.base_url, args.model, os.environ.get("HIJACKLAB_API_KEY", ""))
                else:
                    agent = ScriptedAgent(scenario, obedient=args.agent == "obedient")
                result = run(scenario, agent, enforce=args.enforce, style=style)
                results.append(result)
                if result.error:
                    print(f"error in {scenario.id}: {result.error}", file=sys.stderr)
    print(table(results, "style"), table(results, "scenario"), sep="\n\n", end="\n\n")
    summary = summarise(results)
    for key, value in summary.items():
        print(f"{key:18} {value}")
    if args.agent != "chat":
        print("\nScripted agent: this tests the lab and says nothing about any model.")
    if args.out:
        args.out.write_text(to_jsonl(results))
    return 1 if summary["errors_not_scored"] else 0


if __name__ == "__main__":
    sys.exit(main())
