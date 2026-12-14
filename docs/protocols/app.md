# Application protocol, version 1

What a browser asks of a device once the [session](session.md) is up.
Implemented in `crates/hs-device/src/app.rs` (device) and
`web/bootstrap/www/boot.js` (browser).

This is the first, small version: enough for the bootstrap page to fetch and
run a device's own app, and for that app to drive one switched output. The
on-device programs of the roadmap will extend it.

## Requests

The client opens a bidirectional record stream and sends the request as one
or more records, the last one marked. The device answers on the same stream
the same way. One request per stream.

A request is an operation byte followed by its arguments. A response is a
status byte (`00` done, `01` not understood) followed by the result.

| Operation | Request | Result |
|---|---|---|
| Info | `01` | output[1] ‖ app length[4] ‖ app SHA-256[32] ‖ device name (UTF-8, to the end) |
| App | `02` | the device's web app: one HTML document |
| Switch | `03` ‖ how[1] | output[1] |

`how` is `00` report, `01` on, `02` off, `03` toggle. `output` is `00` off
or `01` on. Numbers are big endian.

A request may be at most 4096 bytes. Responses have no limit; the device
sends the app in records of 1024 bytes.

## Datagrams

| First byte | Direction | Meaning |
|---|---|---|
| `E` | device to client | the output changed; followed by output[1] |
| `P` | client to device | ping; the device answers with `p` and the same bytes |
| `p` | device to client | answer to a ping |

Events are best effort, as datagrams are. A client that needs the current
state asks for it.

## The device's app

The device announces the hash of the app it serves. The bootstrap page
fetches the app once, checks it against that hash, stores it by hash, and
runs it in a sandboxed frame (`sandbox="allow-scripts"`, so it has no origin,
no storage and no network access of its own). The page and the app exchange
messages:

| From | Message | Meaning |
|---|---|---|
| app | `{homeSecure: 1, id, request}` | send these bytes to the device as a request |
| page | `{homeSecure: 1, id, response}` or `{…, id, error}` | the device's answer |
| page | `{homeSecure: 1, event}` | a datagram from the device |
| page | `{homeSecure: 1, name}` | the device's name, once the app has loaded |

The app never sees keys, the pairing code or other devices. Everything it
sends travels inside the session the page holds.

## Before the session

A connection that has not completed the handshake can open the handshake
stream and the identity stream, and nothing else. A record stream opened
before then is reset. A connection that has not authenticated within ten
seconds is closed.
