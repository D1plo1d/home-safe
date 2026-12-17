//! What the device keeps in flash.
//!
//! Five 4 kB sectors at the start of the `nvs` partition (which, in the
//! default partition table, has six):
//!
//! - Sector 0 holds the root secret. It is written once, on first boot,
//!   and never again, because losing it loses the device's identity.
//! - Sectors 1 and 2 hold the device's state, written alternately, each
//!   with a counter and a checksum. A power cut during a write spoils at
//!   most the copy being written; the other is still good.
//! - Sectors 3 and 4 hold the cluster's shared data the same way.
//! - Sector 5 holds the fleet's key and this device's membership card, in
//!   one copy (it is nearly a whole sector): a power cut while it is being
//!   written loses the card, which the owner's app gives again. The list
//!   of revocations is not kept yet: after a restart the device learns it
//!   again from the owner's app. Both want a larger partition, which
//!   updates over the air will need too.
//!
//! The Wi-Fi password and the root secret are stored here as given. A
//! product has to turn on the chip's flash encryption and secure boot;
//! this code uses whichever the bootloader has set up.

use alloc::vec::Vec;

use esp_bootloader_esp_idf::partitions::{
    AutoFlashRegion, DataPartitionSubType, FlashStorage, PARTITION_TABLE_MAX_LEN, PartitionType,
    read_partition_table,
};
use esp_hal::peripherals::FLASH;
use hs_device::State;

const SECTOR: u32 = 4096;
const ROOT_MAGIC: [u8; 4] = *b"HSR1";
const STATE_MAGIC: [u8; 4] = *b"HSS1";
const STORE_MAGIC: [u8; 4] = *b"HSD1";
const FLEET_MAGIC: [u8; 4] = *b"HSF1";
/// Magic, counter, time, length; then the contents; then the checksum.
const RECORD_HEADER: usize = 4 + 4 + 8 + 2;
const STATE_SECTORS: [u32; 2] = [1, 2];
const STORE_SECTORS: [u32; 2] = [3, 4];
const FLEET_SECTORS: [u32; 2] = [5, 5];

/// A record read back from flash.
struct Record {
    counter: u32,
    sector: u32,
    time: u64,
    contents: Vec<u8>,
}

/// What was found in flash at start-up.
pub struct Saved {
    pub root: [u8; 32],
    pub state: Option<Vec<u8>>,
    /// The cluster's shared data.
    pub store: Option<Vec<u8>>,
    /// The fleet's key and this device's card, if it has them.
    pub fleet: Option<Vec<u8>>,
    /// The time of day when the state was last saved.
    pub last_known_time: Option<u64>,
}

pub struct Storage {
    flash: FlashStorage<'static>,
    /// The counter of the newest state record, and the sector it is in.
    newest: Option<(u32, u32)>,
    /// The same for the shared data.
    newest_store: Option<(u32, u32)>,
}

/// CRC-32 (the common reflected one), a bit at a time: it runs rarely.
fn checksum(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

impl Storage {
    pub fn new(flash: FLASH<'static>) -> Self {
        Self {
            flash: FlashStorage::new(flash, Default::default()).expect("flash is usable"),
            newest: None,
            newest_store: None,
        }
    }

    /// Runs `f` on the `nvs` partition. Going through the partition keeps
    /// every read and write inside it, and uses flash encryption when the
    /// bootloader has it on.
    fn with_partition<R>(
        &mut self,
        f: impl FnOnce(&mut AutoFlashRegion<'_, '_>) -> R,
    ) -> Option<R> {
        let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
        let table = read_partition_table(&mut self.flash, &mut table).ok()?;
        let partition = table
            .find_partition(PartitionType::Data(DataPartitionSubType::Nvs))
            .ok()??;
        let mut region = partition.as_auto_flash_region(&mut self.flash);
        Some(f(&mut region))
    }

    fn read(&mut self, sector: u32, out: &mut [u8]) -> bool {
        self.with_partition(|partition| partition.read(sector * SECTOR, out).is_ok())
            .unwrap_or(false)
    }

    fn write(&mut self, sector: u32, bytes: &[u8]) -> bool {
        // Flash is written a word at a time.
        let mut padded = [0xffu8; SECTOR as usize];
        padded[..bytes.len()].copy_from_slice(bytes);
        let len = bytes.len().next_multiple_of(4);
        let at = sector * SECTOR;
        self.with_partition(|partition| {
            partition.erase(at, at + SECTOR).is_ok() && partition.write(at, &padded[..len]).is_ok()
        })
        .unwrap_or(false)
    }

    /// Reads what is stored. On first boot, makes the root secret and
    /// stores it.
    pub fn load(&mut self, entropy: fn(&mut [u8])) -> Saved {
        let mut sector = [0u8; SECTOR as usize];

        let mut root = [0u8; 32];
        let have_root = self.read(0, &mut sector)
            && sector[..4] == ROOT_MAGIC
            && sector[36..40] == checksum(&sector[..36]).to_le_bytes();
        if have_root {
            root.copy_from_slice(&sector[4..36]);
        } else {
            entropy(&mut root);
            let mut record = [0u8; 40];
            record[..4].copy_from_slice(&ROOT_MAGIC);
            record[4..36].copy_from_slice(&root);
            let sum = checksum(&record[..36]);
            record[36..].copy_from_slice(&sum.to_le_bytes());
            // Without a stored root the device would be a different device
            // after every restart. Better to stop here than to run.
            assert!(
                self.write(0, &record),
                "the root secret could not be stored"
            );
        }

        let state = self.newest_record(STATE_MAGIC, STATE_SECTORS);
        let store = self.newest_record(STORE_MAGIC, STORE_SECTORS);
        let fleet = self.newest_record(FLEET_MAGIC, FLEET_SECTORS);
        self.newest = state.as_ref().map(|record| (record.counter, record.sector));
        self.newest_store = store.as_ref().map(|record| (record.counter, record.sector));
        Saved {
            root,
            last_known_time: state
                .as_ref()
                .and_then(|record| (record.time != 0).then_some(record.time)),
            state: state.map(|record| record.contents),
            store: store.map(|record| record.contents),
            fleet: fleet.map(|record| record.contents),
        }
    }

    /// The newer good record of a pair of sectors.
    fn newest_record(&mut self, magic: [u8; 4], sectors: [u32; 2]) -> Option<Record> {
        let mut sector = [0u8; SECTOR as usize];
        let mut newest: Option<Record> = None;
        for index in sectors {
            if !self.read(index, &mut sector) || sector[..4] != magic {
                continue;
            }
            let counter = u32::from_le_bytes(sector[4..8].try_into().expect("four bytes"));
            let time = u64::from_le_bytes(sector[8..16].try_into().expect("eight bytes"));
            let len = usize::from(u16::from_le_bytes([sector[16], sector[17]]));
            let Some(end) = RECORD_HEADER
                .checked_add(len)
                .filter(|end| end + 4 <= sector.len())
            else {
                continue;
            };
            if sector[end..end + 4] != checksum(&sector[..end]).to_le_bytes() {
                continue;
            }
            if newest
                .as_ref()
                .is_none_or(|newest| counter > newest.counter)
            {
                newest = Some(Record {
                    counter,
                    sector: index,
                    time,
                    contents: sector[RECORD_HEADER..end].to_vec(),
                });
            }
        }
        newest
    }

    /// Writes a record to whichever of a pair of sectors does not hold the
    /// newest one. Returns the new newest, or the old one if the write
    /// failed.
    fn write_record(
        &mut self,
        magic: [u8; 4],
        sectors: [u32; 2],
        newest: Option<(u32, u32)>,
        contents: &[u8],
        time: Option<u64>,
    ) -> Option<(u32, u32)> {
        let (counter, sector) = match newest {
            Some((counter, sector)) => (
                counter.wrapping_add(1),
                if sector == sectors[0] {
                    sectors[1]
                } else {
                    sectors[0]
                },
            ),
            None => (1, sectors[0]),
        };
        let mut record = Vec::with_capacity(RECORD_HEADER + contents.len() + 4);
        record.extend_from_slice(&magic);
        record.extend_from_slice(&counter.to_le_bytes());
        record.extend_from_slice(&time.unwrap_or(0).to_le_bytes());
        record.extend_from_slice(&(contents.len() as u16).to_le_bytes());
        record.extend_from_slice(contents);
        let sum = checksum(&record);
        record.extend_from_slice(&sum.to_le_bytes());
        if record.len() <= SECTOR as usize && self.write(sector, &record) {
            Some((counter, sector))
        } else {
            newest
        }
    }

    /// Stores the cluster's shared data. A failure is not reported, as for
    /// the state.
    pub fn save_store(&mut self, store: &[u8]) {
        self.newest_store =
            self.write_record(STORE_MAGIC, STORE_SECTORS, self.newest_store, store, None);
    }

    /// Stores the fleet's key and this device's card; empty when it has
    /// left its fleet.
    pub fn save_fleet(&mut self, fleet: &[u8]) {
        self.write_record(FLEET_MAGIC, FLEET_SECTORS, None, fleet, None);
    }

    /// Stores the device's state and the time. A failure is not reported:
    /// the previous copy stays in place and the next save tries again.
    pub fn save(&mut self, state: &State, time: Option<u64>) {
        let state = state.to_bytes();
        self.newest = self.write_record(STATE_MAGIC, STATE_SECTORS, self.newest, &state, time);
    }
}
