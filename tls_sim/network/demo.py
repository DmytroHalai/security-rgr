import argparse
import logging
import sys

from tls_sim.network.fabric import SecureFatTree
from tls_sim.network.link import LinkConfig
from tls_sim.network.packet import Address
from tls_sim.network.tls import TLS_PORT, NetworkSession


def echo(session: NetworkSession):
    data = yield from session.receive()
    session.send(data.upper())


def main() -> None:
    parser = argparse.ArgumentParser(description="TLS handshake between two hosts of a simulated fat tree")
    parser.add_argument("--client", default="h0")
    parser.add_argument("--server", default="h15")
    parser.add_argument("--k", type=int, default=4)
    parser.add_argument("--mtu", type=int, default=LinkConfig.mtu)
    parser.add_argument("--message", default="hello over fat tree")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    logging.getLogger("tls_sim.pki").setLevel(logging.WARNING)

    fabric = SecureFatTree(args.k, LinkConfig(mtu=args.mtu))
    env = fabric.env
    client, server = fabric.nodes[args.client], fabric.nodes[args.server]
    hops = len(fabric.network.routing.path(args.client, args.server, flow=0)) - 1

    def scenario():
        yield from fabric.enroll_all()
        print(f"--- {len(fabric.nodes)} hosts enrolled at {env.now * 1000:.1f} ms; {args.client} -> {args.server}: {hops} hops")
        server.listen(echo)
        started = env.now
        session = yield from client.connect(Address(args.server, TLS_PORT))
        handshake_time = env.now - started
        session.send(args.message.encode())
        reply = yield from session.receive()
        print(f"--- handshake took {handshake_time * 1000:.1f} ms, reply {reply.decode()!r}")

    env.process(scenario())
    fabric.network.run()
    links = fabric.network.links.values()
    print(f"--- total: {sum(link.stats.packets for link in links)} frames, "
          f"{sum(link.stats.bytes for link in links)} bytes on {len(links)} links")


if __name__ == "__main__":
    main()
