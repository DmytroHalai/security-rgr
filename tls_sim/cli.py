import argparse
import logging
from pathlib import Path

DEFAULT_HOST = "127.0.0.1"
OUTPUT_DIR = Path("output")


def base_parser(description: str, default_port: int) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=default_port)
    return parser


def configure_logging(role: str) -> None:
    logging.basicConfig(level=logging.INFO, format=f"[{role}] %(message)s")
