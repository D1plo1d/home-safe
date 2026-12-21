//! Just enough HTTP/2 to talk to a Tailscale control server: one request
//! at a time, the response's status, and its body streamed through as it
//! arrives. Nothing is buffered beyond a frame header.
//!
//! The header table is set to zero, so the server's headers need no
//! decoder state; only `:status` is read from them.

/// The connection preface every client sends first.
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_HEADER: usize = 9;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 1;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 0x20;

/// Bytes of body consumed before the window is opened again.
const WINDOW_STEP: u32 = 16 * 1024;

/// Something the server said.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// A response began with this status (0 if it could not be read).
    Status(u32, u16),
    /// Some of a response body.
    Data(u32, &'a [u8]),
    /// The response is complete.
    End(u32),
    /// The server reset the stream.
    Reset(u32),
    /// The server is closing the connection.
    GoAway,
}

// `repr(u8)` keeps the idle state all zeros, so a node in a `static`
// needs no initial data.
#[derive(Clone, Copy)]
#[repr(u8)]
enum Reading {
    Header {
        have: usize,
    },
    Payload {
        kind: u8,
        flags: u8,
        stream: u32,
        left: usize,
        skip_tail: usize,
        first: bool,
    },
}

/// One client connection.
pub struct Client {
    reading: Reading,
    header: [u8; FRAME_HEADER],
    small: [u8; 8],
    small_len: usize,
    next_stream: u32,
    to_ack_settings: bool,
    to_ack_ping: Option<[u8; 8]>,
    unacked_connection: u32,
    unacked_stream: u32,
    open_stream: u32,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// A new connection, before the preface.
    pub const fn new() -> Self {
        Self {
            reading: Reading::Header { have: 0 },
            header: [0; FRAME_HEADER],
            small: [0; 8],
            small_len: 0,
            next_stream: 0,
            to_ack_settings: false,
            to_ack_ping: None,
            unacked_connection: 0,
            unacked_stream: 0,
            open_stream: 0,
        }
    }

    /// The preface and this side's settings: no header table, no push.
    pub fn start(&self, out: &mut [u8]) -> Option<usize> {
        let mut w = 0;
        out.get_mut(..PREFACE.len())?.copy_from_slice(PREFACE);
        w += PREFACE.len();
        let settings: [(u16, u32); 2] = [(1, 0), (2, 0)];
        w += frame(&mut out[w..], SETTINGS, 0, 0, 12)?;
        for (id, value) in settings {
            out.get_mut(w..w + 6)?.copy_from_slice(&[
                (id >> 8) as u8,
                id as u8,
                (value >> 24) as u8,
                (value >> 16) as u8,
                (value >> 8) as u8,
                value as u8,
            ]);
            w += 6;
        }
        Some(w)
    }

    /// A POST request's headers. The body follows with [`Self::body`].
    /// Returns the stream and the bytes written.
    pub fn post(&mut self, authority: &str, path: &str, out: &mut [u8]) -> Option<(u32, usize)> {
        // Client streams are odd: 1, 3, 5...
        let stream = self.next_stream * 2 + 1;
        self.next_stream += 1;
        self.open_stream = stream;
        self.unacked_stream = 0;
        let mut block = [0u8; 256];
        let mut n = 0;
        // :method POST, :scheme https (static table).
        block[n] = 0x83;
        block[n + 1] = 0x87;
        n += 2;
        for (name_index, value) in [(4u8, path), (1u8, authority)] {
            let v = value.as_bytes();
            if v.len() > 126 || n + 2 + v.len() > block.len() {
                return None;
            }
            block[n] = name_index;
            block[n + 1] = v.len() as u8;
            block[n + 2..n + 2 + v.len()].copy_from_slice(v);
            n += 2 + v.len();
        }
        let w = frame(out, HEADERS, END_HEADERS, stream, n)?;
        out.get_mut(w..w + n)?.copy_from_slice(&block[..n]);
        Some((stream, w + n))
    }

    /// One DATA frame of a request body.
    pub fn body(&self, stream: u32, data: &[u8], end: bool, out: &mut [u8]) -> Option<usize> {
        let w = frame(
            out,
            DATA,
            if end { END_STREAM } else { 0 },
            stream,
            data.len(),
        )?;
        out.get_mut(w..w + data.len())?.copy_from_slice(data);
        Some(w + data.len())
    }

    /// Acknowledgements and window updates owed to the server.
    pub fn owed(&mut self, out: &mut [u8]) -> Option<usize> {
        let mut w = 0;
        if self.to_ack_settings {
            w += frame(&mut out[w..], SETTINGS, ACK, 0, 0)?;
            self.to_ack_settings = false;
        }
        if let Some(data) = self.to_ack_ping.take() {
            w += frame(&mut out[w..], PING, ACK, 0, 8)?;
            out.get_mut(w..w + 8)?.copy_from_slice(&data);
            w += 8;
        }
        if self.unacked_connection >= WINDOW_STEP {
            w += window_update(&mut out[w..], 0, self.unacked_connection)?;
            self.unacked_connection = 0;
        }
        if self.open_stream != 0 && self.unacked_stream >= WINDOW_STEP {
            w += window_update(&mut out[w..], self.open_stream, self.unacked_stream)?;
            self.unacked_stream = 0;
        }
        Some(w)
    }

    /// Whether [`Self::owed`] has anything to write.
    pub fn owes(&self) -> bool {
        self.to_ack_settings
            || self.to_ack_ping.is_some()
            || self.unacked_connection >= WINDOW_STEP
            || self.unacked_stream >= WINDOW_STEP
    }

    /// Reads bytes from the server, in any pieces. Calls `on` for each
    /// event.
    pub fn read(&mut self, mut input: &[u8], on: &mut impl FnMut(Event<'_>)) {
        while !input.is_empty() {
            match self.reading {
                Reading::Header { have } => {
                    let take = (FRAME_HEADER - have).min(input.len());
                    self.header[have..have + take].copy_from_slice(&input[..take]);
                    input = &input[take..];
                    if have + take < FRAME_HEADER {
                        self.reading = Reading::Header { have: have + take };
                        continue;
                    }
                    let h = self.header;
                    let len = (h[0] as usize) << 16 | (h[1] as usize) << 8 | h[2] as usize;
                    let stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
                    self.small_len = 0;
                    self.reading = Reading::Payload {
                        kind: h[3],
                        flags: h[4],
                        stream,
                        left: len,
                        skip_tail: 0,
                        first: true,
                    };
                    if len == 0 {
                        self.frame_done(on);
                    }
                }
                Reading::Payload {
                    kind,
                    flags,
                    stream,
                    left,
                    skip_tail,
                    first,
                } => {
                    let take = left.min(input.len());
                    let (chunk, rest) = input.split_at(take);
                    input = rest;
                    let left = left - take;
                    let mut skip_tail = skip_tail;
                    let mut chunk = chunk;
                    let mut first = first;
                    if first
                        && flags & PADDED != 0
                        && (kind == DATA || kind == HEADERS)
                        && !chunk.is_empty()
                    {
                        skip_tail = chunk[0] as usize;
                        chunk = &chunk[1..];
                    }
                    first = false;
                    match kind {
                        DATA => {
                            self.unacked_connection += take as u32;
                            if stream == self.open_stream {
                                self.unacked_stream += take as u32;
                            }
                            // Padding is at the end of the payload.
                            let body_left = (left + chunk.len()).saturating_sub(skip_tail);
                            let usable = chunk.len().min(body_left);
                            if usable > 0 {
                                on(Event::Data(stream, &chunk[..usable]));
                            }
                        }
                        HEADERS | CONTINUATION | SETTINGS | PING | GOAWAY | RST_STREAM => {
                            let room = self.small.len() - self.small_len;
                            let keep = room.min(chunk.len());
                            self.small[self.small_len..self.small_len + keep]
                                .copy_from_slice(&chunk[..keep]);
                            self.small_len += keep;
                        }
                        _ => {}
                    }
                    self.reading = Reading::Payload {
                        kind,
                        flags,
                        stream,
                        left,
                        skip_tail,
                        first,
                    };
                    if left == 0 {
                        self.frame_done(on);
                    }
                }
            }
        }
    }

    fn frame_done(&mut self, on: &mut impl FnMut(Event<'_>)) {
        let Reading::Payload {
            kind,
            flags,
            stream,
            ..
        } = self.reading
        else {
            return;
        };
        self.reading = Reading::Header { have: 0 };
        let small = &self.small[..self.small_len];
        match kind {
            HEADERS => {
                let mut block = small;
                if flags & PRIORITY != 0 {
                    block = block.get(5..).unwrap_or(&[]);
                }
                on(Event::Status(stream, status(block)));
                if flags & END_STREAM != 0 {
                    on(Event::End(stream));
                }
            }
            DATA if flags & END_STREAM != 0 => on(Event::End(stream)),
            SETTINGS if flags & ACK == 0 => self.to_ack_settings = true,
            PING if flags & ACK == 0 => {
                self.to_ack_ping = small.try_into().ok();
            }
            GOAWAY => on(Event::GoAway),
            RST_STREAM => on(Event::Reset(stream)),
            _ => {}
        }
    }
}

fn frame(out: &mut [u8], kind: u8, flags: u8, stream: u32, len: usize) -> Option<usize> {
    let h = out.get_mut(..FRAME_HEADER)?;
    h[0] = (len >> 16) as u8;
    h[1] = (len >> 8) as u8;
    h[2] = len as u8;
    h[3] = kind;
    h[4] = flags;
    h[5..9].copy_from_slice(&stream.to_be_bytes());
    Some(FRAME_HEADER)
}

fn window_update(out: &mut [u8], stream: u32, increment: u32) -> Option<usize> {
    let w = frame(out, WINDOW_UPDATE, 0, stream, 4)?;
    out.get_mut(w..w + 4)?
        .copy_from_slice(&increment.to_be_bytes());
    Some(w + 4)
}

/// The `:status` from the first bytes of a header block, which servers
/// send first. Handles the static table's statuses and literal digits,
/// plain or Huffman-coded.
fn status(block: &[u8]) -> u16 {
    let mut b = block;
    // Dynamic table size updates (001xxxxx) come first after a change.
    while let Some(&first) = b.first() {
        if first & 0xe0 == 0x20 {
            b = &b[1..];
        } else {
            break;
        }
    }
    let Some(&first) = b.first() else { return 0 };
    if first & 0x80 != 0 {
        return match first & 0x7f {
            8 => 200,
            9 => 204,
            10 => 206,
            11 => 304,
            12 => 400,
            13 => 404,
            14 => 500,
            _ => 0,
        };
    }
    let name = if first & 0xc0 == 0x40 {
        first & 0x3f
    } else {
        first & 0x0f
    };
    if !(8..=14).contains(&name) {
        return 0;
    }
    let Some(&len_byte) = b.get(1) else { return 0 };
    let len = (len_byte & 0x7f) as usize;
    let Some(value) = b.get(2..2 + len) else {
        return 0;
    };
    if len_byte & 0x80 == 0 {
        return digits(value.iter().copied());
    }
    // Huffman: digits are 5 bits ('0'-'2') or 6 bits ('3'-'9').
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = [0u8; 3];
    let mut got = 0;
    for &byte in value {
        bits = bits << 8 | byte as u32;
        n += 8;
        while n >= 5 && got < 3 {
            let five = (bits >> (n - 5)) & 0x1f;
            if five <= 2 {
                out[got] = b'0' + five as u8;
                got += 1;
                n -= 5;
            } else if n >= 6 {
                let six = (bits >> (n - 6)) & 0x3f;
                if (0x19..=0x1f).contains(&six) {
                    out[got] = b'3' + (six - 0x19) as u8;
                    got += 1;
                    n -= 6;
                } else {
                    return 0;
                }
            } else {
                break;
            }
        }
    }
    if got == 3 {
        digits(out.iter().copied())
    } else {
        0
    }
}

fn digits(d: impl Iterator<Item = u8>) -> u16 {
    let mut v = 0u16;
    for c in d {
        if !c.is_ascii_digit() {
            return 0;
        }
        v = v * 10 + (c - b'0') as u16;
    }
    v
}
