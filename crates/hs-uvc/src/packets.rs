use alloc::vec::Vec;

/// What came of a packet.
#[derive(Debug, PartialEq, Eq)]
pub enum Taken {
    /// Nothing yet.
    Nothing,
    /// A picture, as the camera compressed it.
    Picture(Vec<u8>),
    /// A picture that is damaged, or lacks something. There is nothing of it.
    Lost,
}

/// Makes pictures of a camera's packets (UVC 1.5, 2.4.3).
///
/// What a camera sends in one time slot, or in one bulk transfer, is a payload. It begins
/// with a head: how long that is, and a byte that says which of two pictures this is of,
/// whether it is the end of it, and whether something went wrong in the camera. A payload
/// can come in several packets, so one with the end of a picture is not over before the next
/// begins or nothing more comes.
#[derive(Debug)]
pub struct Assembler {
    picture: Vec<u8>,
    most: usize,
    /// Which of the two pictures this is.
    which: Option<u8>,
    /// Some of it is missing.
    broken: bool,
    end: End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// There is more to come.
    No,
    /// With the last payload.
    Now,
    /// Before the last payload: what comes until the next picture is nothing.
    Past,
}

const WHICH: u8 = 1;
const END: u8 = 2;
const FAILED: u8 = 0x40;

impl Assembler {
    /// For pictures of at most so many bytes.
    pub const fn new(most: usize) -> Self {
        Self {
            picture: Vec::new(),
            most,
            which: None,
            // The first is likely to have begun before this.
            broken: true,
            end: End::No,
        }
    }

    /// One or more packets did not arrive.
    pub const fn lost(&mut self) {
        self.broken = true;
    }

    /// Takes the first packet of a payload, with its head.
    pub fn take(&mut self, packet: &[u8]) -> Taken {
        let mut taken = self.rest();
        let Some((&[len, flags], _)) = packet.split_first_chunk::<2>() else {
            return taken;
        };
        let Some(body) = packet.get(usize::from(len)..).filter(|_| len >= 2) else {
            // Not a head. Some cameras send such a thing now and then.
            self.broken = true;
            return taken;
        };
        let which = flags & WHICH;
        if self.which.is_some_and(|was| was != which) {
            // The next one, though the last may not have been said to have ended.
            if self.end == End::No {
                taken = self.finish();
            }
            self.end = End::No;
        }
        self.which = Some(which);
        if self.end == End::Past {
            return taken;
        }
        if flags & FAILED != 0 {
            self.broken = true;
        }
        self.more(body);
        if flags & END != 0 {
            self.end = End::Now;
        }
        taken
    }

    /// Takes a packet that goes on with the last.
    pub fn more(&mut self, body: &[u8]) {
        if self.end == End::Past {
            return;
        }
        if self.picture.len() + body.len() > self.most {
            self.broken = true;
        }
        if self.broken {
            // The memory is free for something else.
            self.picture = Vec::new();
        } else {
            self.picture.extend_from_slice(body);
        }
    }

    /// Nothing more came for a while.
    pub fn rest(&mut self) -> Taken {
        if self.end != End::Now {
            return Taken::Nothing;
        }
        self.end = End::Past;
        self.finish()
    }

    fn finish(&mut self) -> Taken {
        let picture = core::mem::take(&mut self.picture);
        if core::mem::take(&mut self.broken) {
            return Taken::Lost;
        }
        if picture.is_empty() {
            return Taken::Nothing;
        }
        // The next will be about as large.
        self.picture
            .reserve_exact((picture.len() + picture.len() / 8).min(self.most));
        Taken::Picture(picture)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn packet(which: u8, flags: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![12, 0x80 | which | flags];
        out.extend([0; 10]);
        out.extend(body);
        out
    }

    fn all(assembler: &mut Assembler, packets: &[Vec<u8>]) -> Vec<Taken> {
        let mut taken: Vec<_> = packets
            .iter()
            .map(|packet| assembler.take(packet))
            .collect();
        taken.push(assembler.rest());
        taken.retain(|taken| *taken != Taken::Nothing);
        taken
    }

    fn begun(most: usize) -> Assembler {
        let mut assembler = Assembler::new(most);
        assert_eq!(all(&mut assembler, &[packet(1, END, b"x")]), [Taken::Lost]);
        assembler
    }

    fn picture(bytes: &[u8]) -> Taken {
        Taken::Picture(bytes.to_vec())
    }

    #[test]
    fn pictures_end_where_the_camera_says_or_the_next_begins() {
        let mut camera = begun(100);
        let packets = [
            packet(0, 0, b"ab"),
            packet(0, 0, b""),
            packet(0, END, b"c"),
            // Fill, after the end.
            packet(0, 0, b""),
            packet(0, END, b""),
            packet(1, 0, b"de"),
            // Not said to have ended.
            packet(0, 0, b"f"),
            packet(1, END, b"i"),
            packet(0, END, b"g"),
            // The end by itself.
            packet(1, 0, b"h"),
            packet(1, END, b""),
        ];
        let pictures = [&b"abc"[..], b"de", b"f", b"i", b"g", b"h"].map(picture);
        assert_eq!(all(&mut camera, &packets), pictures);
    }

    #[test]
    fn a_payload_can_come_in_several_packets() {
        let mut camera = begun(100);
        assert_eq!(camera.take(&packet(0, 0, b"ab")), Taken::Nothing);
        camera.more(b"cd");
        assert_eq!(camera.take(&packet(0, END, b"e")), Taken::Nothing);
        // The head said that this is the end of it, and there is more behind.
        camera.more(b"fg");
        assert_eq!(camera.rest(), picture(b"abcdefg"));
        camera.more(b"too late");
        assert_eq!(camera.rest(), Taken::Nothing);
        assert_eq!(all(&mut camera, &[packet(1, END, b"h")]), [picture(b"h")]);
    }

    #[test]
    fn what_lacks_something_is_not_shown() {
        let mut camera = begun(10);
        camera.take(&packet(0, 0, b"ab"));
        camera.lost();
        assert_eq!(all(&mut camera, &[packet(0, END, b"c")]), [Taken::Lost]);
        // The camera says so itself, or it is too large.
        let failed = [packet(1, FAILED, b"a"), packet(1, END, b"b")];
        assert_eq!(all(&mut camera, &failed), [Taken::Lost]);
        let large = [packet(0, 0, &[1; 8]), packet(0, END, &[1; 8])];
        assert_eq!(all(&mut camera, &large), [Taken::Lost]);
        // The next is whole again.
        assert_eq!(all(&mut camera, &[packet(1, END, b"ok")]), [picture(b"ok")]);
        // The end got lost, and with it what it belonged to.
        camera.take(&packet(0, 0, b"ab"));
        camera.lost();
        assert_eq!(
            all(&mut camera, &[packet(1, END, b"c")]),
            [Taken::Lost, picture(b"c")]
        );
    }

    #[test]
    fn nonsense_does_no_harm() {
        let mut camera = begun(50);
        for bad in [&[][..], &[12], &[12, 0], &[0, 0, 1], &[1, 1, 1], &[255; 40]] {
            assert_eq!(camera.take(bad), Taken::Nothing);
        }
        let mut random = 7u32;
        for _ in 0..50_000 {
            let mut byte = || {
                random = random.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (random >> 16) as u8
            };
            let len = usize::from(byte() % 30);
            let bytes: Vec<u8> = (0..len)
                .map(|i| if i == 0 { byte() % 14 } else { byte() })
                .collect();
            if let Taken::Picture(picture) = camera.take(&bytes) {
                assert!(picture.len() <= 50);
            }
        }
    }
}
