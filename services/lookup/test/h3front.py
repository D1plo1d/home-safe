"""An HTTP/3 front for the lookup server in tests, standing in for
Cloudflare's edge: it takes HTTPS over HTTP/3 on a UDP port and passes each
request on to `wrangler dev` over plain HTTP, saying that it came over
HTTPS. It presents the test certificate chain in tools/test-certs.

    python3 h3front.py PORT UPSTREAM [--impostor]

PORT is the UDP port to listen on (the same number as wrangler's TCP port
does nicely: then one `host:port` names both). UPSTREAM is wrangler's base
URL. With --impostor it presents a certificate from a root no device
trusts. Prints "ready" once it is listening.

Needs `aioquic` (pip install aioquic).
"""

import asyncio
import pathlib
import sys
import urllib.error
import urllib.request

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

CERTS = pathlib.Path(__file__).resolve().parents[3] / "tools" / "test-certs"


def forward(upstream, method, path, body):
    request = urllib.request.Request(upstream + path, data=body or None, method=method)
    request.add_header("X-Forwarded-Proto", "https")
    request.add_header("Content-Type", "application/octet-stream")
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status, answer.read()
    except urllib.error.HTTPError as answer:
        return answer.code, answer.read()


class Front(QuicConnectionProtocol):
    upstream = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3 = None
        self.requests = {}

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated) and event.alpn_protocol in H3_ALPN:
            self.h3 = H3Connection(self._quic)
        if self.h3 is None:
            return
        for h3_event in self.h3.handle_event(event):
            stream = h3_event.stream_id
            if isinstance(h3_event, HeadersReceived):
                headers = dict(h3_event.headers)
                self.requests[stream] = [headers, b""]
            elif isinstance(h3_event, DataReceived) and stream in self.requests:
                self.requests[stream][1] += h3_event.data
            else:
                continue
            if h3_event.stream_ended:
                headers, body = self.requests.pop(stream)
                asyncio.ensure_future(self.answer(stream, headers, body))

    async def answer(self, stream, headers, body):
        method = headers[b":method"].decode()
        path = headers[b":path"].decode()
        status, content = await asyncio.get_running_loop().run_in_executor(
            None, forward, self.upstream, method, path, body
        )
        print(f"h3front: {method} {path} -> {status}", flush=True)
        self.h3.send_headers(stream, [(b":status", str(status).encode())], end_stream=not content)
        if content:
            self.h3.send_data(stream, content, end_stream=True)
        self.transmit()


async def main():
    port, upstream = int(sys.argv[1]), sys.argv[2]
    impostor = "--impostor" in sys.argv
    Front.upstream = upstream
    configuration = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    configuration.load_cert_chain(
        CERTS / ("impostor-chain.pem" if impostor else "server-chain.pem"),
        CERTS / "server-key.pem",
    )
    await serve("127.0.0.1", port, configuration=configuration, create_protocol=Front)
    print("ready", flush=True)
    await asyncio.Future()


asyncio.run(main())
