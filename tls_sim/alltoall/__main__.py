import argparse

from tls_sim.alltoall.exchange import AllToAllExchange, ExchangeReport
from tls_sim.alltoall.schedules import SCHEDULES
from tls_sim.network.fabric import SecureFatTree
from tls_sim.network.link import LinkConfig

COLUMNS = ("schedule", "rounds", "delivered", "correct", "time, s", "frames", "bytes", "max queue", "busiest link")


def row(report: ExchangeReport) -> tuple:
    traffic = report.traffic
    return (
        report.schedule,
        report.rounds,
        f"{report.delivered}/{report.messages}",
        report.correct,
        f"{report.duration:.3f}",
        traffic.frames,
        traffic.bytes,
        traffic.max_queue,
        f"{'->'.join(traffic.busiest_link)} ({traffic.busiest_link_bytes} B)",
    )


def print_table(rows: list[tuple]) -> None:
    cells = [COLUMNS, *[tuple(map(str, r)) for r in rows]]
    widths = [max(len(line[i]) for line in cells) for i in range(len(COLUMNS))]
    for line in cells:
        print("  ".join(cell.ljust(width) for cell, width in zip(line, widths)))


def main() -> None:
    parser = argparse.ArgumentParser(description="All-to-all personalized exchange over TLS in a simulated fat tree")
    parser.add_argument("--schedule", choices=[*SCHEDULES, "all"], default="all")
    parser.add_argument("--k", type=int, default=4)
    parser.add_argument("--mtu", type=int, default=LinkConfig.mtu)
    parser.add_argument("--size", type=int, default=256, help="message size in bytes")
    args = parser.parse_args()

    names = list(SCHEDULES) if args.schedule == "all" else [args.schedule]
    reports = [
        AllToAllExchange(SecureFatTree(args.k, LinkConfig(mtu=args.mtu)), SCHEDULES[name], args.size).run()
        for name in names
    ]
    print_table([row(report) for report in reports])


if __name__ == "__main__":
    main()
