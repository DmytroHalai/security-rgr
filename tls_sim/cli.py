import argparse
import logging
from pathlib import Path

from tls_sim.pki import CA_PORT

DEFAULT_HOST = "127.0.0.1"
OUTPUT_DIR = Path("output")


def base_parser(description: str, default_port: int) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=default_port)
    return parser


def add_ca_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--ca-host", default=DEFAULT_HOST)
    parser.add_argument("--ca-port", type=int, default=CA_PORT)


def configure_logging(role: str) -> None:
    logging.basicConfig(level=logging.INFO, format=f"[{role}] %(message)s")
