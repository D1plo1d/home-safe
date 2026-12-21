//! A push JSON tokenizer for documents larger than memory: bytes go in, in
//! pieces of any size, and tokens come out. Strings longer than the
//! buffer come out cut short and marked so; the caller ignores those.

/// Longest string or number kept whole.
pub const CAP: usize = 96;

/// A token.
#[derive(Debug, PartialEq, Eq)]
pub enum Token<'a> {
    /// `{`
    BeginObject,
    /// `}`
    EndObject,
    /// `[`
    BeginArray,
    /// `]`
    EndArray,
    /// An object key. `whole` is false if it was longer than [`CAP`].
    Key(&'a [u8], bool),
    /// A string value.
    Str(&'a [u8], bool),
    /// A number, as written.
    Number(&'a [u8]),
    /// `true` or `false`.
    Bool(bool),
    /// `null`
    Null,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum State {
    Value,
    Str { escape: u8, key: bool },
    Number,
    Word,
}

/// The tokenizer.
pub struct Tokenizer {
    state: State,
    buf: [u8; CAP],
    len: usize,
    /// The current string was longer than the buffer.
    cut: bool,
    /// Per depth: whether the container is an object and whether a key is
    /// expected next. Up to 32 levels; deeper documents are refused.
    objects: u32,
    expect_key: u32,
    depth: u8,
    unicode: u16,
    unicode_left: u8,
}

/// The document is not JSON this tokenizer accepts.
#[derive(Debug, PartialEq, Eq)]
pub struct Malformed;

impl Default for Tokenizer {
    fn default() -> Self {
        Self::new()
    }
}

impl Tokenizer {
    /// Ready for a document.
    pub const fn new() -> Self {
        Self {
            state: State::Value,
            buf: [0; CAP],
            len: 0,
            cut: false,
            objects: 0,
            expect_key: 0,
            depth: 0,
            unicode: 0,
            unicode_left: 0,
        }
    }

    /// How deep the current position is.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    fn push_byte(&mut self, b: u8) {
        if self.len < CAP {
            self.buf[self.len] = b;
            self.len += 1;
        } else {
            self.cut = true;
        }
    }

    fn in_object(&self) -> bool {
        self.depth > 0 && self.objects & (1 << (self.depth - 1)) != 0
    }

    fn key_next(&self) -> bool {
        self.in_object() && self.expect_key & (1 << (self.depth - 1)) != 0
    }

    fn set_key_next(&mut self, v: bool) {
        if self.depth > 0 {
            let bit = 1 << (self.depth - 1);
            if v {
                self.expect_key |= bit;
            } else {
                self.expect_key &= !bit;
            }
        }
    }

    /// Feeds bytes; calls `on` for each token.
    pub fn feed(
        &mut self,
        input: &[u8],
        on: &mut impl FnMut(Token<'_>, u8),
    ) -> Result<(), Malformed> {
        let mut i = 0;
        while i < input.len() {
            let b = input[i];
            match self.state {
                State::Str { escape, key } => {
                    i += 1;
                    if self.unicode_left > 0 {
                        let d = (b as char).to_digit(16).ok_or(Malformed)? as u16;
                        self.unicode = self.unicode << 4 | d;
                        self.unicode_left -= 1;
                        if self.unicode_left == 0 {
                            let c = self.unicode;
                            self.push_byte(if c < 0x80 { c as u8 } else { b'?' });
                        }
                        continue;
                    }
                    if escape == 1 {
                        self.state = State::Str { escape: 0, key };
                        match b {
                            b'n' => self.push_byte(b'\n'),
                            b't' => self.push_byte(b'\t'),
                            b'r' => self.push_byte(b'\r'),
                            b'b' => self.push_byte(8),
                            b'f' => self.push_byte(12),
                            b'u' => {
                                self.unicode = 0;
                                self.unicode_left = 4;
                            }
                            other => self.push_byte(other),
                        }
                        continue;
                    }
                    match b {
                        b'\\' => self.state = State::Str { escape: 1, key },
                        b'"' => {
                            self.state = State::Value;
                            let (s, whole) = (&self.buf[..self.len], !self.cut);
                            if key {
                                on(Token::Key(s, whole), self.depth);
                            } else {
                                on(Token::Str(s, whole), self.depth);
                            }
                            if key {
                                self.set_key_next(false);
                            } else {
                                self.after_value();
                            }
                        }
                        _ => self.push_byte(b),
                    }
                }
                State::Number | State::Word => {
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'+' | b'.') {
                        self.push_byte(b);
                        i += 1;
                        continue;
                    }
                    self.finish_scalar(on)?;
                }
                State::Value => {
                    i += 1;
                    match b {
                        b' ' | b'\n' | b'\r' | b'\t' | b':' => {}
                        b',' => {
                            if self.in_object() {
                                self.set_key_next(true);
                            }
                        }
                        b'{' | b'[' => {
                            if self.depth >= 32 {
                                return Err(Malformed);
                            }
                            self.depth += 1;
                            let bit = 1 << (self.depth - 1);
                            if b == b'{' {
                                self.objects |= bit;
                                self.expect_key |= bit;
                                on(Token::BeginObject, self.depth);
                            } else {
                                self.objects &= !bit;
                                on(Token::BeginArray, self.depth);
                            }
                        }
                        b'}' | b']' => {
                            if self.depth == 0 {
                                return Err(Malformed);
                            }
                            self.depth -= 1;
                            on(
                                if b == b'}' {
                                    Token::EndObject
                                } else {
                                    Token::EndArray
                                },
                                self.depth,
                            );
                            self.after_value();
                        }
                        b'"' => {
                            self.len = 0;
                            self.cut = false;
                            self.state = State::Str {
                                escape: 0,
                                key: self.key_next(),
                            };
                        }
                        b'-' | b'0'..=b'9' => {
                            self.len = 0;
                            self.cut = false;
                            self.push_byte(b);
                            self.state = State::Number;
                        }
                        b't' | b'f' | b'n' => {
                            self.len = 0;
                            self.cut = false;
                            self.push_byte(b);
                            self.state = State::Word;
                        }
                        _ => return Err(Malformed),
                    }
                }
            }
        }
        Ok(())
    }

    /// Ends the document: a number at the very end needs this.
    pub fn end(&mut self, on: &mut impl FnMut(Token<'_>, u8)) -> Result<(), Malformed> {
        if matches!(self.state, State::Number | State::Word) {
            self.finish_scalar(on)?;
        }
        if self.depth != 0 || self.state != State::Value {
            return Err(Malformed);
        }
        Ok(())
    }

    fn finish_scalar(&mut self, on: &mut impl FnMut(Token<'_>, u8)) -> Result<(), Malformed> {
        let s = &self.buf[..self.len];
        let depth = self.depth;
        match self.state {
            State::Number => on(Token::Number(s), depth),
            _ => match s {
                b"true" => on(Token::Bool(true), depth),
                b"false" => on(Token::Bool(false), depth),
                b"null" => on(Token::Null, depth),
                _ => return Err(Malformed),
            },
        }
        self.state = State::Value;
        self.after_value();
        Ok(())
    }

    fn after_value(&mut self) {}
}
