//! A stick as the FAT library wants it.

use core::cell::RefCell;
use core::fmt;

use embassy_futures::block_on;
use embedded_sdmmc::{Block, BlockCount, BlockDevice, BlockIdx};

use crate::stick::{BLOCK, Fault, Link, Stick};

/// The stick does not do what it should: most often it was pulled out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lost(pub Fault);

impl fmt::Display for Lost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the stick does not work: {:?}", self.0)
    }
}

impl core::error::Error for Lost {}

/// The blocks of a stick. Whoever reads or writes waits for it, while the USB port goes on by interrupts.
///
/// Where a stick has no partition table, and begins with its file system, there is a block before it here with
/// a table that says where that is. Nothing is written there.
pub struct Disk<L> {
    stick: RefCell<Stick<L>>,
    /// How many blocks the file system is further on than on the stick.
    shift: u32,
    /// Once it was gone it stays so: another may have been put in since.
    lost: RefCell<Option<Lost>>,
}

/// Whether a block is the first of a FAT file system.
fn begins_fat(block: &[u8; BLOCK]) -> bool {
    // A jump over what follows, blocks of 512 bytes, and which kind of FAT it is.
    let jumps = block[0] == 0xe9 || (block[0] == 0xeb && block[2] == 0x90);
    jumps
        && block[11..13] == (BLOCK as u16).to_le_bytes()
        && (block[82..87] == *b"FAT32" || block[54..58] == *b"FAT1")
}

impl<L: Link> Disk<L> {
    /// Looks at the beginning of a stick.
    pub async fn new(mut stick: Stick<L>) -> Result<Self, Fault> {
        let mut first = [0; BLOCK];
        stick.read(0, &mut first).await?;
        Ok(Self {
            stick: RefCell::new(stick),
            shift: u32::from(begins_fat(&first)),
            lost: RefCell::new(None),
        })
    }

    /// The table that a stick without one gets.
    fn table(&self) -> [u8; BLOCK] {
        let mut out = [0; BLOCK];
        // One partition of FAT32, which the library finds out about for itself.
        out[446 + 4] = 0x0c;
        out[446 + 8..446 + 12].copy_from_slice(&self.shift.to_le_bytes());
        let blocks = self.stick.borrow().blocks();
        out[446 + 12..446 + 16].copy_from_slice(&blocks.to_le_bytes());
        out[510..].copy_from_slice(&[0x55, 0xaa]);
        out
    }

    fn done<T>(&self, done: Result<T, Fault>) -> Result<T, Lost> {
        done.map_err(|why| {
            let why = Lost(why);
            self.lost.borrow_mut().get_or_insert(why);
            why
        })
    }

    fn is_there(&self) -> Result<(), Lost> {
        self.lost.borrow().map_or(Ok(()), Err)
    }
}

impl<L: Link> BlockDevice for Disk<L> {
    type Error = Lost;

    fn read(&self, blocks: &mut [Block], from: BlockIdx) -> Result<(), Lost> {
        self.is_there()?;
        for (at, block) in (from.0..).zip(blocks) {
            match at.checked_sub(self.shift) {
                None => block.contents = self.table(),
                Some(at) => {
                    let mut stick = self.stick.borrow_mut();
                    self.done(block_on(stick.read(at, &mut block.contents)))?;
                }
            }
        }
        Ok(())
    }

    fn write(&self, blocks: &[Block], from: BlockIdx) -> Result<(), Lost> {
        self.is_there()?;
        let mut stick = self.stick.borrow_mut();
        for (at, block) in (from.0..).zip(blocks) {
            let at = at.checked_sub(self.shift).ok_or(Lost(Fault::Protected))?;
            self.done(block_on(stick.write(at, &block.contents)))?;
        }
        // Files are safe against a power cut only if blocks get there in the order in which they are written.
        self.done(block_on(stick.settle()))
    }

    fn num_blocks(&self) -> Result<BlockCount, Lost> {
        Ok(BlockCount(
            self.stick.borrow().blocks().saturating_add(self.shift),
        ))
    }
}
