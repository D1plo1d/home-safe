//! The commands, one after the other, and what to do if one goes wrong.

use crate::scsi::{BEGINS, Command, ENDS, ended};

/// Bytes of a block. Sticks with larger ones are refused, as the FAT library knows no others.
pub const BLOCK: usize = 512;
/// How many blocks are read or written at a time: 64 kB, which some sticks take no more than.
const MOST: usize = 128;
/// How often something is tried, and how often a stick is asked whether it is ready by now, a tenth of
/// a second apart.
const TRIES: u32 = 4;
const PATIENCE: u32 = 50;
const PAUSE_MS: u32 = 100;

/// Which way bytes go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// From the stick.
    In,
    /// To the stick.
    Out,
}

/// What can go wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// It has been pulled out.
    Gone,
    /// It did not want that, and has to be told to go on: [`Link::go_on`].
    Stalls,
    /// It does not answer as it should.
    Usb,
    /// It is no stick, or one with blocks that are not 512 bytes, or with more than 2 TB.
    Other,
    /// It cannot be written to.
    Protected,
    /// It cannot read or write something any more.
    Worn,
}

/// The way to a stick.
pub trait Link {
    /// Sends these bytes.
    fn send(&mut self, bytes: &[u8]) -> impl Future<Output = Result<(), Fault>>;
    /// Takes what it sends, up to as many bytes as there is room for, and says how many came.
    fn fetch(&mut self, out: &mut [u8]) -> impl Future<Output = Result<usize, Fault>>;
    /// Has it go on that way after it stalled.
    fn go_on(&mut self, way: Way) -> impl Future<Output = Result<(), Fault>>;
    /// Has it forget the command that it is in.
    fn forget(&mut self) -> impl Future<Output = Result<(), Fault>>;
    /// Waits.
    fn pause(&mut self, ms: u32) -> impl Future<Output = ()>;
}

/// The data of a command.
enum Data<'a> {
    None,
    In(&'a mut [u8]),
    Out(&'a [u8]),
}

impl Data<'_> {
    /// The same once more.
    fn again(&mut self) -> Data<'_> {
        match self {
            Self::None => Data::None,
            Self::In(out) => Data::In(out),
            Self::Out(bytes) => Data::Out(bytes),
        }
    }
}

/// How a command went that came to an end.
#[derive(PartialEq, Eq)]
enum Went {
    Well,
    /// The stick knows why.
    Wrong,
}

/// A stick that is ready.
#[derive(Debug)]
pub struct Stick<L> {
    link: L,
    tag: u32,
    blocks: u32,
    /// It knows how to write down what it holds.
    settles: bool,
}

impl<L: Link> Stick<L> {
    /// Waits until a stick is ready that was just plugged in, and asks how large it is.
    pub async fn start(link: L) -> Result<Self, Fault> {
        let mut new = Self {
            link,
            tag: 0,
            blocks: 0,
            settles: true,
        };
        let mut what = [0; 36];
        new.surely(Command::what(), Data::In(&mut what)).await?;
        // A disk, and not the drive for a CD that some sticks also claim to be.
        if what[0] & 0x1f != 0 {
            return Err(Fault::Other);
        }
        let mut waited = 0;
        loop {
            match new.surely(Command::is_ready(), Data::None).await {
                Ok(()) => break,
                Err(Fault::Gone) => return Err(Fault::Gone),
                Err(why) if waited == PATIENCE => return Err(why),
                Err(_) => waited += 1,
            }
            new.link.pause(PAUSE_MS).await;
        }
        let mut size = [0; 8];
        new.surely(Command::size(), Data::In(&mut size)).await?;
        let word = |at: usize| u32::from_be_bytes([0, 1, 2, 3].map(|i| size[at + i]));
        // It says which is the last, or that this is not enough to say so.
        new.blocks = word(0).checked_add(1).ok_or(Fault::Other)?;
        match word(4) as usize {
            BLOCK => Ok(new),
            _ => Err(Fault::Other),
        }
    }

    /// How many blocks it has.
    pub fn blocks(&self) -> u32 {
        self.blocks
    }

    fn has(&self, from: u32, bytes: usize) -> bool {
        let count = (bytes / BLOCK) as u32;
        let ends = from.checked_add(count);
        bytes.is_multiple_of(BLOCK) && ends.is_some_and(|ends| ends <= self.blocks)
    }

    /// Reads whole blocks.
    pub async fn read(&mut self, from: u32, out: &mut [u8]) -> Result<(), Fault> {
        if !self.has(from, out.len()) {
            return Err(Fault::Worn);
        }
        let mut at = from;
        for piece in out.chunks_mut(MOST * BLOCK) {
            let count = (piece.len() / BLOCK) as u16;
            let command = Command::read(at, count);
            self.surely(command, Data::In(piece)).await?;
            at += u32::from(count);
        }
        Ok(())
    }

    /// Writes whole blocks. They are only sure to be there after [`Self::settle`].
    pub async fn write(&mut self, from: u32, bytes: &[u8]) -> Result<(), Fault> {
        if !self.has(from, bytes.len()) {
            return Err(Fault::Worn);
        }
        let mut at = from;
        for piece in bytes.chunks(MOST * BLOCK) {
            let count = (piece.len() / BLOCK) as u16;
            let command = Command::write(at, count);
            self.surely(command, Data::Out(piece)).await?;
            at += u32::from(count);
        }
        Ok(())
    }

    /// Has it write down what it holds in its memory. Many know nothing of that, and hold nothing.
    pub async fn settle(&mut self) -> Result<(), Fault> {
        if !self.settles {
            return Ok(());
        }
        match self.surely(Command::settle(), Data::None).await {
            Err(Fault::Other) => {
                self.settles = false;
                Ok(())
            }
            done => done,
        }
    }

    /// Gives a command until it is done, a few times.
    async fn surely(&mut self, command: Command, mut data: Data<'_>) -> Result<(), Fault> {
        let mut last = Fault::Usb;
        for _ in 0..TRIES {
            last = match self.once(command, data.again()).await {
                Ok(Went::Well) => return Ok(()),
                Ok(Went::Wrong) => match self.why().await? {
                    // Nothing that trying again would help.
                    why @ (Fault::Protected | Fault::Other) => return Err(why),
                    why => why,
                },
                Err(Fault::Gone) => return Err(Fault::Gone),
                Err(why) => {
                    self.begin_again().await?;
                    why
                }
            };
        }
        Err(last)
    }

    /// What it says went wrong.
    async fn why(&mut self) -> Result<Fault, Fault> {
        let mut said = [0; 18];
        match self.once(Command::why(), Data::In(&mut said)).await {
            Ok(Went::Well) => {}
            Err(Fault::Gone) => return Err(Fault::Gone),
            _ => {
                self.begin_again().await?;
                return Ok(Fault::Usb);
            }
        }
        Ok(match said[2] & 15 {
            // Nothing, or it is not ready, or has just been plugged in.
            0 | 2 | 6 => Fault::Usb,
            // It does not know that command.
            5 => Fault::Other,
            7 => Fault::Protected,
            _ => Fault::Worn,
        })
    }

    /// Has it expect a command, whatever it was in.
    async fn begin_again(&mut self) -> Result<(), Fault> {
        // What fails here fails again with the next command, unless it is gone.
        let gone = |done: Result<(), Fault>| match done {
            Err(Fault::Gone) => Err(Fault::Gone),
            _ => Ok(()),
        };
        gone(self.link.forget().await)?;
        gone(self.link.go_on(Way::In).await)?;
        gone(self.link.go_on(Way::Out).await)
    }

    /// Gives a command.
    async fn once(&mut self, command: Command, data: Data<'_>) -> Result<Went, Fault> {
        self.tag = self.tag.wrapping_add(1);
        let begins: [u8; BEGINS] = command.begins(self.tag);
        self.link.send(&begins).await?;
        let moved = match data {
            Data::None => Ok(0),
            Data::Out(bytes) => self.link.send(bytes).await.map(|()| bytes.len()),
            Data::In(out) => self.fetch_all(out).await,
        };
        let moved = match moved {
            Ok(moved) => Some(moved),
            // It says why once it has been told to go on.
            Err(Fault::Stalls) => {
                self.link.go_on(command.way).await?;
                None
            }
            Err(why) => return Err(why),
        };
        let mut ends = [0; ENDS];
        let got = match self.link.fetch(&mut ends).await {
            Err(Fault::Stalls) => {
                self.link.go_on(Way::In).await?;
                self.link.fetch(&mut ends).await?
            }
            got => got?,
        };
        let (left, is_done) = ended(&ends[..got], self.tag).ok_or(Fault::Usb)?;
        match (is_done, moved) {
            (false, _) => Ok(Went::Wrong),
            (true, Some(moved)) if left == 0 && moved == command.data as usize => Ok(Went::Well),
            // Half of it is as good as nothing.
            _ => Err(Fault::Usb),
        }
    }

    async fn fetch_all(&mut self, out: &mut [u8]) -> Result<usize, Fault> {
        let mut at = 0;
        while at < out.len() {
            match self.link.fetch(&mut out[at..]).await? {
                0 => break,
                got => at += got,
            }
        }
        Ok(at)
    }
}
