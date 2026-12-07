"""Command-line entry point for the initial public catalogue."""

import argparse
import json
from importlib.metadata import version
from importlib.resources import files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="invsec", description="Local security audit tooling.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {version('invsec-cli')}")
    commands = parser.add_subparsers(dest="command", required=True)
    topics = commands.add_parser("topics", help="List audit topics in the bundled catalogue.")
    topics.add_argument("--lang", choices=("en", "pt-BR", "es"), default="en")
    args = parser.parse_args(argv)

    catalogue = files("invsec").joinpath("data", "topics.json")
    for topic in json.loads(catalogue.read_text(encoding="utf-8"))["topics"]:
        print(f"{topic['id']}\t{topic['titles'][args.lang]}")
    return 0
