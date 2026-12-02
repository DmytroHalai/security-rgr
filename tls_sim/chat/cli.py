import argparse
import logging
from pathlib import Path

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8443
DOWNLOADS = Path("output") / "downloads"


def parse_args(description: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    return parser.parse_args()


def configure_logging(role: str) -> None:
    logging.basicConfig(level=logging.INFO, format=f"[{role}] %(message)s")
