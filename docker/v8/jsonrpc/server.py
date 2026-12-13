"""Real JSON-RPC server using the `jsonrpcserver` library (third-party, PyPI).

This is a REAL-DAEMON for the v0.36.27+ sweep — not stdlib mimicking docs.
The `jsonrpcserver` library handles all JSON-RPC 2.0 parsing, method
dispatch, error framing. We register ETH-style methods so the dispatcher's
Ethereum / Bitcoin / Geth probes land on real handlers.
"""
import http.server
from jsonrpcserver import method, Result, Success, serve, dispatch


@method
def web3_clientVersion() -> Result:
    return Success("Geth/v1.13.5-stable-916d6a44/linux-amd64/go1.21.4")


@method
def eth_blockNumber() -> Result:
    return Success("0x12a05f200")


@method
def eth_chainId() -> Result:
    return Success("0x1")


@method
def net_version() -> Result:
    return Success("1")


@method
def eth_syncing() -> Result:
    return Success(False)


@method
def eth_accounts() -> Result:
    return Success([])


@method
def net_peerCount() -> Result:
    return Success("0x10")


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        response = dispatch(body)
        payload = response.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        return


def main():
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8545), _Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
