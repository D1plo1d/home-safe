//! What a device is, beyond a switched output.
//!
//! The device core gets a browser safely to the device. What the device then
//! does (print, heat water, open blinds) is a [`Machine`]'s, which a product
//! brings along with the web app that drives it. See `docs/protocols/app.md`,
//! "The machine".

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use hs_access::{Asker, People};

use crate::access::Permission;

pub use hs_cluster::ledger::{Outcome, Proposal, Version};

use crate::light::Showing;
use crate::own::{NotWritten, Write};

/// The longest request a machine is sent, after the operation byte: room for
/// sending it a file in pieces, or what somebody has written about it. Small
/// chips have less.
pub const MAX_MACHINE_REQUEST: usize = if cfg!(feature = "compact") {
    16 * 1024
} else {
    48 * 1024
};

/// The most bytes of an event: it has to fit a datagram.
pub const MAX_MACHINE_EVENT: usize = 1000;

/// The most bytes one device's machine can say to another's at once: it has to
/// fit a packet.
pub const MAX_MACHINE_MESSAGE: usize = 1100;

/// Another device, as a machine knows it: the first eight bytes of its identity.
pub type Member = [u8; 8];

/// The devices a machine shares its work with: the cell its owner put it in
/// (`docs/protocols/cluster.md`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cell {
    /// This device.
    pub me: Member,
    /// The others, and whether each was heard from in the last minute and a half.
    pub others: Vec<(Member, bool)>,
    /// The same of those that are only there to help with something, as their owner said
    /// (a camera that looks at a printer): they decide nothing, and share none of the work.
    /// For one of them `others` is whom it helps.
    pub helpers: Vec<(Member, bool)>,
    /// The cell's number in its fleet, if it is in one: others of the fleet can say something
    /// to it by that ([`Far::Cell`]).
    pub number: Option<u16>,
}

/// Whom a machine says something to that is not only for one device of its own cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Far {
    /// Any device of another cell, a different one each time.
    Anyone,
    /// All devices of other cells that this one is linked with, some five. What each of them
    /// says to its own gets to all of a fleet.
    Near,
    /// Any device of that cell, a different one each time.
    Cell(u16),
    /// This one, if there is a link with it: somebody who has said something.
    Device(Member),
}

/// Something that can happen on a machine, or that it can do for somebody else
/// (`docs/protocols/access.md`, "One thing after another").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// What it is called, beginning with its product's name: "printer.done". It never changes
    /// its meaning.
    pub what: &'static str,
    /// What the app calls it: "A print is done", "Play a sound".
    pub title: &'static str,
    /// For what it can do: the permission that somebody needs who gives a code for it.
    pub needs: &'static str,
    /// For what it can do: what with, if there is a choice. What the app calls each, and what
    /// [`Machine::act`] is then told.
    pub choices: Vec<(String, Vec<u8>)>,
}

/// What a shared file is known by.
pub type FileId = [u8; 32];

/// What a shared file is encrypted with.
pub type FileKey = [u8; 32];

/// Names a file in the fleet, and lets whoever has it read that file, and have it
/// forgotten: give it to nobody else. Made with `FileNaming` (feature `files`).
#[derive(Clone, PartialEq, Eq)]
pub struct FileRef {
    /// Which file: a hash of its length and all of it, encrypted.
    pub id: FileId,
    /// What it is encrypted with.
    pub key: FileKey,
    /// How many bytes it has.
    pub len: u32,
}

impl core::fmt::Debug for FileRef {
    /// Without its key.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FileRef({:02x?}, {} bytes)", &self.id[..4], self.len)
    }
}

/// A file to bring here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetch {
    /// Which.
    pub file: FileRef,
    /// Those of the cell that should have it, if that is known. They are asked
    /// before the others.
    pub from: Vec<Member>,
    /// Another cell whose devices should have it, if that is known.
    pub cell: Option<u16>,
}

/// Why a file did not come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchProblem {
    /// No device that is there has it, or not as its reference says.
    NotFound,
    /// [`Machine::fetched`] said to stop.
    Stopped,
}

/// How the device stands with being set up, for a machine with a screen of its own.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Setup<'a> {
    /// The link to draw as a QR code, for a phone to scan. Only while the device has no
    /// owner: whoever has seen it could set the device up in their place if it were ever
    /// put back to how it was new. So it is not to be kept, nor shown once this is
    /// `None`.
    pub link: Option<&'a str>,
    /// The link to draw when somebody asks for the device's code who has lost their phones:
    /// with that and their backup code they come back. There is no secret in it, so it can be
    /// shown to anybody at any time, and the device cannot be set up with it.
    pub way_back: &'a str,
    /// What the status light says, for those who would rather read it.
    pub showing: Showing,
}

impl core::fmt::Debug for Setup<'_> {
    /// Without the link, which has a secret in it.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Setup")
            .field("has_link", &self.link.is_some())
            .field("showing", &self.showing)
            .finish()
    }
}

/// Who watches a machine's pictures.
#[cfg(feature = "pictures")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Watched {
    /// How many browsers.
    pub watchers: usize,
    /// Bytes a second that get through to the one that gets the most, or 0 while that is
    /// not known. For choosing how large the pictures are to be.
    pub gets: u32,
}

/// How a cell stands with what its machines agree on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    /// Something can be decided now, as far as this device knows. It takes some
    /// seconds to notice that it cannot any more.
    pub decides: bool,
    /// How often an admin has told one of the cell to go on without the others.
    pub alone: u32,
    /// The devices that decide: more than half of them have to be there.
    pub voters: Vec<Member>,
    /// If there are two, the one of them that goes on without the other; the other does
    /// not without it.
    pub casting: Option<Member>,
}

/// What a device is, beyond a switched output.
///
/// Every request comes from a user the device has let in, over the session.
/// Nothing here may take long: the device does nothing else meanwhile.
pub trait Machine {
    /// Answers a request of the device's web app. `owner` says whether it
    /// comes from the device's owner. The answer is the machine's own, status
    /// and all.
    fn request(&mut self, owner: bool, request: &[u8]) -> Vec<u8>;

    /// The same, for a machine that lets different people do different things
    /// (`docs/protocols/access.md`): `asker` says who it is and what they may. One that does
    /// not have this answers admins only.
    fn request_from(&mut self, asker: &Asker<'_>, request: &[u8]) -> Vec<u8> {
        if asker.is_admin() {
            self.request(true, request)
        } else {
            alloc::vec![crate::app::STATUS_NOT_OWNER]
        }
    }

    /// What there is on it that can be allowed or not.
    fn permissions(&self) -> &'static [Permission] {
        &[]
    }

    /// Whether somebody who is connected is to hear of an [`event`](Machine::event). Admins
    /// always do.
    fn may_hear(&self, _asker: &Asker<'_>, _event: &[u8]) -> bool {
        false
    }

    /// Whether somebody may be shown its pictures now. Asked again and again while they
    /// watch. Who may only watch one thing ([`Asker::thing`]) may not, unless the product
    /// knows that this is what is to be seen.
    fn may_watch(&self, asker: &Asker<'_>) -> bool {
        asker.may(crate::access::CAMERA) && asker.thing().is_none()
    }

    /// The papers that say who may do what, for a machine that has to look something up in
    /// them later: who it was that another device passes a request on for, say
    /// ([`hs_access::Who::to_bytes`]). It keeps a copy then. `None`: the device is in no
    /// fleet, and there are none. Told at first, and when something in them has changed.
    fn people(&mut self, _people: Option<&People>) {}

    /// What can happen here that other devices can be told to do something about.
    fn events(&self) -> Vec<Offer> {
        Vec::new()
    }

    /// One of its [`events`](Machine::events) that has just happened, if any. Asked often.
    /// What follows from it is what an admin has said.
    fn happened(&mut self) -> Option<&'static str> {
        None
    }

    /// What it can do because something happened elsewhere, or somebody has used a code.
    fn actions(&self) -> Vec<Offer> {
        Vec::new()
    }

    /// Does one of its [`actions`](Machine::actions). Whether it may has been seen to.
    /// `false`: it cannot now, or there is nothing like that.
    fn act(&mut self, _what: &str, _with: &[u8]) -> bool {
        false
    }

    /// Something every browser connected should hear of now, if anything, in at
    /// most [`MAX_MACHINE_EVENT`] bytes. Asked often. Events can be lost, as
    /// datagrams can.
    fn event(&mut self) -> Option<Vec<u8>> {
        None
    }

    /// What to keep across restarts, if it has changed since this was last
    /// asked. Asked every few seconds. It has to be all of it: it replaces what
    /// was kept before. The firmware has room for 16,000 bytes,
    /// and for 65,000 with a partition table that gives `hs` 1.2 MB or more.
    fn keep(&mut self) -> Option<Vec<u8>> {
        None
    }

    /// Takes back what [`Machine::keep`] gave last. Called once, before
    /// anything else but [`Machine::files`].
    fn restore(&mut self, _kept: &[u8]) {}

    /// How the device stands with being set up. Told at first, and when it changes.
    fn setup(&mut self, _setup: &Setup<'_>) {}

    /// The time of day, in milliseconds since 1970, which a device learns from the network.
    /// Told as soon as it is known, and every minute from then on.
    fn clock(&mut self, _unix_ms: u64) {}

    /// How many bytes a second its pictures may take now, or `None` if it has none to
    /// show. They take the time of the processor that does everything else, and the
    /// memory's: a machine with something better to do says less, down to nothing.
    #[cfg(feature = "pictures")]
    fn picture_room(&self) -> Option<u32> {
        None
    }

    /// The picture to show somebody who was shown the one with this number last: a newer
    /// one, or of H.264 the next. Its number says whether any was passed over, and then it
    /// has to be one that needs none ([`hs_film::Reel::after`]). Asked only while somebody
    /// watches, each time a browser has been sent the last one
    /// (`docs/protocols/pictures.md`).
    #[cfg(feature = "pictures")]
    fn picture(&mut self, _after: Option<u32>, _watched: &Watched) -> Option<hs_film::Frame> {
        None
    }

    /// Whether it has a use for large files that outlast a restart.
    fn wants_files(&self) -> bool {
        false
    }

    /// Gives it the large files on the device's SD card, or `None` if there is
    /// no card that can be used. Called once and first of all, if it wants them.
    fn files(&mut self, _files: Option<Box<dyn Files>>) {}

    /// Something to write to the device's own data, which every device of its
    /// fleet can read (`docs/protocols/proofs.md`), if anything. Asked often;
    /// what came of it is told to [`Machine::written`]. Each write wears the
    /// flash a little, so one every few seconds at most, for a day's work.
    fn write(&mut self) -> Option<Write> {
        None
    }

    /// What came of the last [`Machine::write`].
    fn written(&mut self, _outcome: Result<(), NotWritten>) {}

    /// The devices of its cell. Told at first, and when it changes. `random` is
    /// different every time.
    fn cell(&mut self, _cell: &Cell, _random: u64) {}

    /// Something to say to the machine of another device of the cell, if
    /// anything, in at most [`MAX_MACHINE_MESSAGE`] bytes. Asked often. It is
    /// encrypted on the way, and can be lost, as packets can.
    fn say(&mut self) -> Option<(Member, Vec<u8>)> {
        None
    }

    /// Something the machine of another device of the cell said.
    fn hear(&mut self, _from: Member, _message: &[u8]) {}

    /// Something to say to machines of other cells of the fleet, if anything, in at most
    /// [`MAX_MACHINE_MESSAGE`] bytes. Asked often. It is encrypted on the way. It can be lost,
    /// and is if there is no such device, and it can take seconds, as a link may have to be
    /// made first. Only with the feature `far`, as `files` and `records` have.
    fn say_far(&mut self) -> Option<(Far, Vec<u8>)> {
        None
    }

    /// Something the machine of another device of the fleet said, that is not only for this
    /// one's cell.
    fn hear_far(&mut self, _from: Member, _message: &[u8]) {}

    /// Fills a buffer with random bytes, good enough for keys: for a new file's,
    /// say. Given once, when the device takes the machine.
    fn random(&mut self, _random: fn(&mut [u8])) {}

    /// A file to bring here from whichever devices of the fleet have it, if any
    /// (feature `files`, `docs/protocols/files.md`). Asked often: the same one until
    /// [`Machine::fetch_over`], or something else to drop it.
    fn fetch(&mut self) -> Option<Fetch> {
        None
    }

    /// The next bytes of the file being fetched, decrypted, from its start to its
    /// end, up to a kilobyte at a time. It can start over at 0, if what came
    /// before was not that file. `false`: stop.
    fn fetched(&mut self, _id: &FileId, _at: u32, _bytes: &[u8]) -> bool {
        false
    }

    /// The file is all here and is what its reference says; or why not. Until
    /// this says `Ok`, what came is not to be used.
    fn fetch_over(&mut self, _id: &FileId, _how: Result<(), FetchProblem>) {}

    /// Another device wants a file. If this machine has it whole: its key, and
    /// how many bytes from `at` on it put into `out`, which has room for up to 16
    /// kB, fewer than there is room for only at the file's end. The device
    /// encrypts them.
    fn give(&mut self, _id: &FileId, _at: u32, _out: &mut [u8]) -> Option<(FileKey, usize)> {
        None
    }

    /// The files that are to outlive this device, counted from 0, `None` after the
    /// last. Others of the fleet with a card keep them then, in pieces, so that each
    /// piece is on three devices, this one included if it has it, and
    /// this device sees to it that it stays so. It need not have the file itself:
    /// the more devices want one kept, the less it depends on any of them. Files that
    /// nobody wants kept any more are forgotten after thirty days. Asked often.
    fn kept_file(&mut self, _index: usize) -> Option<FileRef> {
        None
    }

    /// How many devices there are that a kept file is on, counted now: if it is not
    /// all on each, on how many the piece is that is on the fewest.
    fn file_copies(&mut self, _id: &FileId, _copies: usize) {}

    /// A file that is of no use to anybody any more: whoever keeps it for others is
    /// told to forget it. Asked often; each is given once. Nobody may want it kept
    /// any more, or it can come back.
    fn file_to_forget(&mut self) -> Option<FileRef> {
        None
    }

    /// Something for the cell's machines to agree on, if anything (feature `records`,
    /// `docs/protocols/records.md`): a record that is to be made, if there is none yet
    /// (`was` is `None`), changed, if it is still as it was, or removed. Asked often;
    /// each is given once, and [`Machine::decided`] says what came of it, however long
    /// that takes: while more than half of the cell's devices are not there, nothing is
    /// decided. If the device restarts before that nobody says so: look what the
    /// record is then, and ask again.
    fn propose(&mut self) -> Option<Proposal> {
        None
    }

    /// What came of a proposal. [`Outcome::Done`]: it is so in all of the cell, and no
    /// other machine was told the same of another value.
    fn decided(&mut self, _proposal: &Proposal, _outcome: Outcome) {}

    /// What a record is now, and since which version; `None`: it is not there any more.
    /// Told of every one after a start, and when one changes.
    fn record(&mut self, _key: &[u8], _now: Option<(&[u8], Version)>) {}

    /// Two parts of the cell went on by themselves, told so by an admin, and are one
    /// again: what is a record to be that both have changed, since they were together,
    /// to something else? Not asked about one that is the same in both, or that only
    /// one of them has changed. Asked on one device only; all are told what
    /// becomes of it. If a link breaks meanwhile it can be asked again, `ours` being what
    /// came of it the first time: the same has to come of that.
    fn merge(
        &mut self,
        _key: &[u8],
        ours: Option<&[u8]>,
        _theirs: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        ours.map(<[u8]>::to_vec)
    }

    /// How the cell stands, at first and when that changes; `None`: this device is in
    /// no cell, and has nobody to agree with.
    fn standing(&mut self, _standing: Option<&Standing>) {}

    /// Whether a restart now would do harm. The device puts off restarting into
    /// new firmware until it would not.
    fn busy(&self) -> bool {
        false
    }

    /// Whether it does something now that has to be on time. Writing to flash stops
    /// whatever runs from there for some tens of milliseconds at a time, so the device
    /// puts off fetching new firmware until this is no longer so.
    fn keeps_time(&self) -> bool {
        false
    }
}

/// The machine of a device that has none.
#[cfg_attr(not(any(feature = "files", feature = "records")), allow(dead_code))]
pub(crate) struct NoMachine;

impl Machine for NoMachine {
    fn request(&mut self, _owner: bool, _request: &[u8]) -> Vec<u8> {
        Vec::new()
    }
}

/// Large files on the device's SD card, sealed so that only this device can read
/// them. Each is written once, from start to end, and then read anywhere. See
/// `docs/protocols/card.md`, "A machine's files".
///
/// Reading and writing 16 kB takes some tens of milliseconds, and the device
/// does nothing else meanwhile.
pub trait Files {
    /// The files there are, whole: their numbers and lengths. One that was still
    /// being written when the power went is not among them.
    fn list(&self) -> Vec<(u32, u32)>;

    /// Whether the card has failed or was taken out. Nothing works from then on
    /// until the device starts again.
    fn is_lost(&self) -> bool;

    /// Begins a file of `len` bytes, in place of any with the same number.
    /// `false` if there are too many files, or too many being written at once.
    fn create(&mut self, id: u32, len: u32) -> Result<bool, FileProblem>;

    /// Writes the next bytes of a file that was begun. `false` if they are not
    /// the next, or more than it was to have.
    fn write(&mut self, id: u32, at: u32, bytes: &[u8]) -> Result<bool, FileProblem>;

    /// Reads from `at` on, and returns how many bytes: fewer than there is room
    /// for only at the file's end, and none if there is no such file, whole, or
    /// it has been changed.
    fn read(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, FileProblem>;

    /// Like [`Files::read`], but also of one that is being written, as far as it is.
    fn peek(&mut self, id: u32, at: u32, out: &mut [u8]) -> Result<usize, FileProblem> {
        self.read(id, at, out)
    }

    /// Sees to it that what has been written of a file so far is found again if the power
    /// goes ([`Files::cut`]), but for the last four kilobytes. It takes some milliseconds:
    /// for every few seconds.
    fn save(&mut self, _id: u32) -> Result<(), FileProblem> {
        Ok(())
    }

    /// Ends a file that is being written before it is as long as it was to be, with zeros
    /// up to a multiple of 4080 bytes. It is one like any other then, and as long as what
    /// there is of it, but after a restart counts as cut short. `false` if it is not being
    /// written.
    fn finish(&mut self, _id: u32) -> Result<bool, FileProblem> {
        Ok(false)
    }

    /// The files that were being written when the power went, and how much there is of
    /// each. Their room is used for others unless they are taken with [`Files::rescue`],
    /// after each start.
    fn cut(&self) -> Vec<(u32, u32)> {
        Vec::new()
    }

    /// From now on a file that was cut short is one like any other. `false` if there is
    /// none with this number.
    fn rescue(&mut self, _id: u32) -> bool {
        false
    }

    /// Reads from `at` on of a file that somebody else has put on the card, as it is there:
    /// `name` in a directory of the card's root, both as FAT's short names (`NAME.EXT`), such
    /// as what a computer copied there. How many bytes: none if there is no such file, or no
    /// card. Nobody vouches for what is in it.
    fn read_beside(
        &mut self,
        _directory: &str,
        _name: &str,
        _at: u32,
        _out: &mut [u8],
    ) -> Result<usize, FileProblem> {
        Ok(0)
    }

    /// Forgets a file, whole or not, and gives its room back.
    fn remove(&mut self, id: u32) -> Result<(), FileProblem>;
}

/// Why something could not be done with a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileProblem {
    /// The card is full. The file that was being written is gone, and the rest
    /// as it was.
    Full,
    /// See [`Files::is_lost`].
    Lost,
}
