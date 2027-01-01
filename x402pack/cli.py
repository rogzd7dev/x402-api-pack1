"""CLI: python3 -m x402pack.cli serve [--port N] [--mock]

--mock swaps the network transport for deterministic offline fixtures so
the demo (and the acceptance run) never touches the real network.
"""
import argparse

from .server import Pack, create_server
from .transport import MockTransport
from . import samples


def main(argv=None):
    ap = argparse.ArgumentParser(prog="x402pack")
    sub = ap.add_subparsers(dest="cmd", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8895)
    serve.add_argument("--mock", action="store_true",
                       help="use offline mock transport fixtures")
    args = ap.parse_args(argv)
    if args.cmd == "serve":
        pack = Pack(transport=MockTransport(samples.routes())) if args.mock else Pack()
        try:
            server = create_server(args.host, args.port, pack)
        except (OSError, ValueError, OverflowError) as e:
            ap.exit(1, f"error: cannot listen on {args.host}:{args.port}: {e}\n")
        print(f"listening on http://{args.host}:{args.port} "
              f"({'mock' if args.mock else 'live'} transport)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()


if __name__ == "__main__":
    main()
