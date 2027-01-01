//! What the device keeps in flash.
//!
//! In the `hs` data partition of the device's own partition tables
//! (`partitions/`), in 4 kB sectors:
//!
//! | Sectors | What | Copies |
//! |---|---|---|
//! | 0 | the root secret, written once on first boot and never again | 1 |
//! | 1–2 | the device's state | 2 |
//! | 3–4 | the cluster's shared data | 2 |
//! | 5–8 | the fleet's key, this device's card and its cell's roster (8 kB a copy) | 2 |
//! | 9–12 | the fleet's revocations (8 kB a copy) | 2 |
//! | 13–20 | updates over the air: releases held and fetched, the policy, boots of a new image (16 kB a copy) | 2 |
//! | 21–84 | data of the device's own ([`Storage::own_data`]) | 2 |
//! | 85–148 | who may do what ([`hs_device::Device::access_bytes`], 128 kB a copy) | 2 |
//! | 149–162 | what brings back people who have lost all their phones ([`hs_device::Device::recovery_bytes`], 28 kB a copy) | 2 |
//! | 163–255 | kept for held shards and programs | |
//! | 256– | what a product built on this firmware keeps ([`Storage::save_product`]); only the 8 MB table has them, and what a product's own table gives. What a machine keeps is in 48–143 of these, 192 kB a copy, if there are as many | 2 |
//!
//! Each kind is written to its copies in turn, each with a counter and a
//! checksum, so a power cut during a write spoils at most the copy being
//! written. Losing the root secret would lose the device's identity, which
//! is why it is never rewritten.
//!
//! Flashed with the chip's default partition table instead, which has no
//! `hs` partition, the device falls back to the first six sectors of `nvs`
//! as it used before: the fleet in one copy, no revocations, and no data of
//! its own.
//!
//! The Wi-Fi password and the root secret are stored here as given. A
//! product has to turn on the chip's flash encryption and secure boot;
//! this code uses whichever the bootloader has set up (the partition
//! tables mark `hs` encrypted).

use alloc::vec::Vec;

use esp_bootloader_esp_idf::ota::OtaImageState;
use esp_bootloader_esp_idf::ota_updater::OtaUpdater;
use esp_bootloader_esp_idf::partitions::{
    AutoFlashRegion, DataPartitionSubType, FlashStorage, PARTITION_TABLE_MAX_LEN, PartitionType,
    read_partition_table,
};
use esp_hal::peripherals::FLASH;
use hs_device::{Boot, ImageSlot, State};

const SECTOR: u32 = 4096;
const ROOT_MAGIC: [u8; 4] = *b"HSR1";
const STATE_MAGIC: [u8; 4] = *b"HSS1";
const STORE_MAGIC: [u8; 4] = *b"HSD1";
const FLEET_MAGIC: [u8; 4] = *b"HSF1";
const REVOCATIONS_MAGIC: [u8; 4] = *b"HSV1";
const UPDATES_MAGIC: [u8; 4] = *b"HSU1";
const ACCESS_MAGIC: [u8; 4] = *b"HSA1";
const RECOVERY_MAGIC: [u8; 4] = *b"HSB1";
const PRODUCT_MAGIC: [u8; 4] = *b"HSP1";
/// What a product keeps if that is longer than two bytes can say: how long it is comes first.
const PRODUCT_LONG_MAGIC: [u8; 4] = *b"HSPA";
/// Data of the device's own: the first sector and how many. The most a
/// chip has of it (`board::ROOM`) fits half of that one and a half times.
const OWN_DATA: (u32, u32) = (21, 64);
/// What writes are padded to: flash encryption takes nothing smaller.
const BLOCK: usize = 16;
/// The first sector a product may use for itself.
const PRODUCT_FIRST: u32 = 256;
/// Magic, counter, time, length; then the contents; then the checksum.
const RECORD_HEADER: usize = 4 + 4 + 8 + 2;
/// The label of the partition kept for this firmware.
const LABEL: &str = "hs";

/// Where a record may go: a first sector and how many follow.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    first: u32,
    sectors: u32,
}

const fn slot(first: u32, sectors: u32) -> Slot {
    Slot { first, sectors }
}

impl Slot {
    fn len(&self) -> usize {
        (self.sectors * SECTOR) as usize
    }
}

/// `sectors` sectors of a product's own, counting from the first of those.
pub const fn product_slot(first: u32, sectors: u32) -> Slot {
    slot(PRODUCT_FIRST + first, sectors)
}

/// Where each kind of record goes.
struct Layout {
    state: [Slot; 2],
    store: [Slot; 2],
    fleet: [Slot; 2],
    /// `None` where there is no room.
    revocations: Option<[Slot; 2]>,
    updates: Option<[Slot; 2]>,
    access: Option<[Slot; 2]>,
    recovery: Option<[Slot; 2]>,
}

/// In the `hs` partition.
const OWN: Layout = Layout {
    state: [slot(1, 1), slot(2, 1)],
    store: [slot(3, 1), slot(4, 1)],
    fleet: [slot(5, 2), slot(7, 2)],
    revocations: Some([slot(9, 2), slot(11, 2)]),
    updates: Some([slot(13, 4), slot(17, 4)]),
    access: Some([slot(85, 32), slot(117, 32)]),
    recovery: Some([slot(149, 7), slot(156, 7)]),
};

/// In the default table's `nvs`, which has six sectors.
const FALLBACK: Layout = Layout {
    state: [slot(1, 1), slot(2, 1)],
    store: [slot(3, 1), slot(4, 1)],
    fleet: [slot(5, 1), slot(5, 1)],
    revocations: None,
    updates: None,
    access: None,
    recovery: None,
};

/// A record read back from flash.
struct Record {
    counter: u32,
    slot: Slot,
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
    /// The fleet's revocations, if any were kept.
    pub revocations: Option<Vec<u8>>,
    /// Where updates stood.
    pub updates: Option<Vec<u8>>,
    /// Who may do what.
    pub access: Option<Vec<u8>>,
    /// What brings people back who have lost all their phones.
    pub recovery: Option<Vec<u8>>,
    /// The time of day when the state was last saved.
    pub last_known_time: Option<u64>,
}

pub struct Storage {
    flash: FlashStorage<'static>,
    /// Whether there is an `hs` partition (else `nvs`), once known.
    own: bool,
    /// The counter of the newest state record, and its slot.
    newest: Option<(u32, Slot)>,
    /// The same for the shared data, the fleet and the revocations.
    newest_store: Option<(u32, Slot)>,
    newest_fleet: Option<(u32, Slot)>,
    newest_revocations: Option<(u32, Slot)>,
    newest_updates: Option<(u32, Slot)>,
    newest_access: Option<(u32, Slot)>,
    newest_recovery: Option<(u32, Slot)>,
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

/// What a record's length counts: bytes, or fours of them for one that can be longer than
/// two bytes can say. Such a one is a whole number of them.
const fn unit(magic: [u8; 4]) -> usize {
    if magic[3] == ACCESS_MAGIC[3] && magic[2] == ACCESS_MAGIC[2] {
        4
    } else if magic[3] == PRODUCT_LONG_MAGIC[3] {
        16
    } else {
        1
    }
}

impl Storage {
    pub fn new(flash: FLASH<'static>) -> Self {
        Self {
            flash: FlashStorage::new(flash, Default::default()).expect("flash is usable"),
            own: false,
            newest: None,
            newest_store: None,
            newest_fleet: None,
            newest_revocations: None,
            newest_updates: None,
            newest_access: None,
            newest_recovery: None,
        }
    }

    fn layout(&self) -> &'static Layout {
        if self.own { &OWN } else { &FALLBACK }
    }

    /// Runs `f` on the `hs` partition, or `nvs` without one. Going through
    /// the partition keeps every read and write inside it, and uses flash
    /// encryption when the bootloader has it on.
    fn with_partition<R>(
        &mut self,
        f: impl FnOnce(&mut AutoFlashRegion<'_, '_>) -> R,
    ) -> Option<R> {
        let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
        let table = read_partition_table(&mut self.flash, &mut table).ok()?;
        let wanted = if self.own {
            DataPartitionSubType::Undefined
        } else {
            DataPartitionSubType::Nvs
        };
        let partition = table.iter().find(|entry| {
            entry.partition_type() == PartitionType::Data(wanted)
                && (!self.own || entry.label_as_str() == LABEL)
        })?;
        let mut region = partition.as_auto_flash_region(&mut self.flash);
        Some(f(&mut region))
    }

    /// Whether the partition table has an `hs` partition.
    fn find_own(&mut self) -> bool {
        let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
        read_partition_table(&mut self.flash, &mut table).is_ok_and(|table| {
            table.iter().any(|entry| {
                entry.partition_type() == PartitionType::Data(DataPartitionSubType::Undefined)
                    && entry.label_as_str() == LABEL
            })
        })
    }

    fn read(&mut self, sector: u32, out: &mut [u8]) -> bool {
        self.with_partition(|partition| partition.read(sector * SECTOR, out).is_ok())
            .unwrap_or(false)
    }

    /// Erases `slot` and writes `bytes` at its start.
    fn write(&mut self, slot: Slot, bytes: &[u8]) -> bool {
        if bytes.len() > slot.len() {
            return false;
        }
        let mut padded = Vec::with_capacity(bytes.len().next_multiple_of(BLOCK));
        padded.extend_from_slice(bytes);
        padded.resize(bytes.len().next_multiple_of(BLOCK), 0xff);
        let at = slot.first * SECTOR;
        // What was behind a longer one stays, and nobody reads it.
        let end = at + (padded.len() as u32).next_multiple_of(SECTOR);
        self.with_partition(|partition| {
            partition.erase(at, end).is_ok() && partition.write(at, &padded).is_ok()
        })
        .unwrap_or(false)
    }

    /// Reads what is stored. On first boot, makes the root secret and
    /// stores it.
    pub fn load(&mut self, entropy: fn(&mut [u8])) -> Saved {
        self.own = self.find_own();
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
                self.write(slot(0, 1), &record),
                "the root secret could not be stored"
            );
        }

        let layout = self.layout();
        let state = self.newest_record(STATE_MAGIC, layout.state);
        let store = self.newest_record(STORE_MAGIC, layout.store);
        let fleet = self.newest_record(FLEET_MAGIC, layout.fleet);
        let revocations = layout
            .revocations
            .and_then(|slots| self.newest_record(REVOCATIONS_MAGIC, slots));
        let updates = layout
            .updates
            .and_then(|slots| self.newest_record(UPDATES_MAGIC, slots));
        let access = layout
            .access
            .and_then(|slots| self.newest_record(ACCESS_MAGIC, slots));
        let recovery = layout
            .recovery
            .and_then(|slots| self.newest_record(RECOVERY_MAGIC, slots));
        let place = |record: &Option<Record>| record.as_ref().map(|r| (r.counter, r.slot));
        self.newest_updates = place(&updates);
        self.newest_access = place(&access);
        self.newest_recovery = place(&recovery);
        self.newest = place(&state);
        self.newest_store = place(&store);
        self.newest_fleet = place(&fleet);
        self.newest_revocations = place(&revocations);
        Saved {
            root,
            last_known_time: state
                .as_ref()
                .and_then(|record| (record.time != 0).then_some(record.time)),
            state: state.map(|record| record.contents),
            store: store.map(|record| record.contents),
            fleet: fleet.map(|record| record.contents),
            revocations: revocations.map(|record| record.contents),
            updates: updates.map(|record| record.contents),
            access: access.map(|record| record.contents),
            recovery: recovery.map(|record| record.contents),
        }
    }

    /// The newer good record of a pair of slots.
    fn newest_record(&mut self, magic: [u8; 4], slots: [Slot; 2]) -> Option<Record> {
        let mut newest: Option<Record> = None;
        for (index, slot) in slots.into_iter().enumerate() {
            if index == 1 && slot == slots[0] {
                break;
            }
            let mut head = [0u8; RECORD_HEADER];
            if !self.read(slot.first, &mut head) || head[..4] != magic {
                continue;
            }
            let counter = u32::from_le_bytes(head[4..8].try_into().expect("four bytes"));
            let time = u64::from_le_bytes(head[8..16].try_into().expect("eight bytes"));
            let len = usize::from(u16::from_le_bytes([head[16], head[17]])) * unit(magic);
            let end = RECORD_HEADER + len;
            if end + 4 > slot.len() {
                continue;
            }
            let mut record = alloc::vec![0u8; end + 4];
            if !self.read(slot.first, &mut record)
                || record[end..] != checksum(&record[..end]).to_le_bytes()
            {
                continue;
            }
            if newest
                .as_ref()
                .is_none_or(|newest| counter > newest.counter)
            {
                record.truncate(end);
                record.drain(..RECORD_HEADER);
                newest = Some(Record {
                    counter,
                    slot,
                    time,
                    contents: record,
                });
            }
        }
        newest
    }

    /// Writes a record to whichever of a pair of slots does not hold the
    /// newest one. Returns the new newest, or the old one if the write
    /// failed.
    fn write_record(
        &mut self,
        magic: [u8; 4],
        slots: [Slot; 2],
        newest: Option<(u32, Slot)>,
        contents: &[u8],
        time: Option<u64>,
    ) -> Option<(u32, Slot)> {
        let (counter, slot) = match newest {
            Some((counter, slot)) => (
                counter.wrapping_add(1),
                if slot == slots[0] { slots[1] } else { slots[0] },
            ),
            None => (1, slots[0]),
        };
        let Ok(length) = u16::try_from(contents.len() / unit(magic)) else {
            return newest;
        };
        let mut record = Vec::with_capacity(RECORD_HEADER + contents.len() + 4);
        record.extend_from_slice(&magic);
        record.extend_from_slice(&counter.to_le_bytes());
        record.extend_from_slice(&time.unwrap_or(0).to_le_bytes());
        record.extend_from_slice(&length.to_le_bytes());
        record.extend_from_slice(contents);
        let sum = checksum(&record);
        record.extend_from_slice(&sum.to_le_bytes());
        if self.write(slot, &record) {
            Some((counter, slot))
        } else {
            newest
        }
    }

    /// Stores the cluster's shared data. A failure is not reported, as for
    /// the state.
    pub fn save_store(&mut self, store: &[u8]) {
        let slots = self.layout().store;
        self.newest_store = self.write_record(STORE_MAGIC, slots, self.newest_store, store, None);
    }

    /// Stores the fleet's key, this device's card and its cell's roster;
    /// empty when it has left its fleet.
    pub fn save_fleet(&mut self, fleet: &[u8]) {
        let slots = self.layout().fleet;
        self.newest_fleet = self.write_record(FLEET_MAGIC, slots, self.newest_fleet, fleet, None);
    }

    /// Stores the fleet's revocations, where there is room for them.
    pub fn save_revocations(&mut self, revocations: &[u8]) {
        let Some(slots) = self.layout().revocations else {
            return;
        };
        self.newest_revocations = self.write_record(
            REVOCATIONS_MAGIC,
            slots,
            self.newest_revocations,
            revocations,
            None,
        );
    }

    /// How many sectors a product has for itself, from the first of
    /// [`product_slot`] on: some hundreds with this firmware's own table. None
    /// without an `hs` partition.
    pub fn product_sectors(&mut self) -> u32 {
        if !self.own {
            return 0;
        }
        let size = self.with_partition(|partition| partition.capacity() as u32);
        (size.unwrap_or(0) / SECTOR).saturating_sub(PRODUCT_FIRST)
    }

    /// Reads back what a product stored in a pair of slots (from
    /// [`product_slot`]). The two may be the same: then there is one copy,
    /// which a power cut while it is written loses.
    pub fn load_product(&mut self, slots: [Slot; 2]) -> Option<Vec<u8>> {
        if !self.own {
            return None;
        }
        let (record, is_long) = self.newest_product(slots)?;
        let mut contents = record.contents;
        if is_long {
            let len = u32::from_le_bytes(*contents.first_chunk()?) as usize;
            contents.drain(..4);
            if len > contents.len() {
                return None;
            }
            contents.truncate(len);
        }
        Some(contents)
    }

    /// The newer of what a product keeps there, and whether it is a long one.
    fn newest_product(&mut self, slots: [Slot; 2]) -> Option<(Record, bool)> {
        let short = self.newest_record(PRODUCT_MAGIC, slots);
        let long = self.newest_record(PRODUCT_LONG_MAGIC, slots);
        match (short, long) {
            (Some(short), Some(long)) if short.counter > long.counter => Some((short, false)),
            (_, Some(long)) => Some((long, true)),
            (short, None) => Some((short?, false)),
        }
    }

    /// Stores something of a product's own there: in 48 bytes less than the
    /// slot has, and at most a megabyte. A failure is not reported.
    pub fn save_product(&mut self, slots: [Slot; 2], contents: &[u8]) {
        if !self.own {
            return;
        }
        let newest = self
            .newest_product(slots)
            .map(|(record, _)| (record.counter, record.slot));
        if contents.len() <= usize::from(u16::MAX) {
            self.write_record(PRODUCT_MAGIC, slots, newest, contents, None);
            return;
        }
        let unit = unit(PRODUCT_LONG_MAGIC);
        let mut long = Vec::with_capacity((contents.len() + 4).next_multiple_of(unit));
        long.extend_from_slice(&(contents.len() as u32).to_le_bytes());
        long.extend_from_slice(contents);
        long.resize(long.len().next_multiple_of(unit), 0);
        self.write_record(PRODUCT_LONG_MAGIC, slots, newest, &long, None);
    }

    /// The flash for data of the device's own: none without an `hs`
    /// partition.
    #[allow(dead_code)] // Without the feature `data`, and in products.
    pub fn own_data(&mut self) -> OwnData<'_> {
        OwnData(self)
    }

    /// Stores where updates stand, where there is room.
    pub fn save_updates(&mut self, updates: &[u8]) {
        let Some(slots) = self.layout().updates else {
            return;
        };
        self.newest_updates =
            self.write_record(UPDATES_MAGIC, slots, self.newest_updates, updates, None);
    }

    /// Stores who may do what, where there is room.
    pub fn save_access(&mut self, mut access: Vec<u8>) {
        let Some(slots) = self.layout().access else {
            return;
        };
        // What is behind the last paper is passed over.
        access.resize(access.len().next_multiple_of(unit(ACCESS_MAGIC)), 0);
        self.newest_access =
            self.write_record(ACCESS_MAGIC, slots, self.newest_access, &access, None);
    }

    /// Stores what brings people back who have lost all their phones, where there is room
    /// for it.
    pub fn save_recovery(&mut self, recovery: &[u8]) {
        let Some(slots) = self.layout().recovery else {
            return;
        };
        self.newest_recovery =
            self.write_record(RECOVERY_MAGIC, slots, self.newest_recovery, recovery, None);
    }

    /// Writes `bytes` at `offset` of the app slot not running, erasing
    /// each 4 kB sector as the writing reaches it (writes come in order).
    pub fn write_image(&mut self, offset: u32, bytes: &[u8]) -> bool {
        let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
        let Ok(mut ota) = OtaUpdater::new(&mut self.flash, &mut table) else {
            return false;
        };
        let Ok((mut region, _)) = ota.next_partition() else {
            return false;
        };
        let end = offset + bytes.len() as u32;
        let mut at = offset.next_multiple_of(SECTOR);
        while at < end {
            if region.erase(at, at + SECTOR).is_err() {
                return false;
            }
            at += SECTOR;
        }
        let mut padded = bytes.to_vec();
        padded.resize(bytes.len().next_multiple_of(BLOCK), 0xff);
        region.write(offset, &padded).is_ok()
    }

    /// Reads `len` bytes at `offset` of an app slot.
    pub fn read_image(&mut self, slot: ImageSlot, offset: u32, len: u32) -> Option<Vec<u8>> {
        let mut out = alloc::vec![0u8; len as usize];
        let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
        match slot {
            ImageSlot::Idle => {
                let mut ota = OtaUpdater::new(&mut self.flash, &mut table).ok()?;
                let (mut region, _) = ota.next_partition().ok()?;
                region.read(offset, &mut out).ok()?;
            }
            ImageSlot::Running => {
                let table = read_partition_table(&mut self.flash, &mut table).ok()?;
                let running = table.booted_partition().ok()??;
                running
                    .as_auto_flash_region(&mut self.flash)
                    .read(offset, &mut out)
                    .ok()?;
            }
        }
        Some(out)
    }

    /// Whether the image running is new and not yet confirmed. A device
    /// flashed over USB has no update data, and counts as confirmed.
    pub fn boot(&mut self) -> Boot {
        let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
        let state = OtaUpdater::new(&mut self.flash, &mut table)
            .and_then(|mut ota| ota.current_ota_state());
        match state {
            Ok(OtaImageState::New | OtaImageState::PendingVerify) => Boot::OnTrial,
            _ => Boot::Confirmed,
        }
    }

    /// Boots the idle slot next, as a new image. The caller restarts.
    pub fn install(&mut self) -> bool {
        let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
        OtaUpdater::new(&mut self.flash, &mut table)
            .and_then(|mut ota| {
                ota.activate_next_partition()?;
                ota.set_current_ota_state(OtaImageState::New)
            })
            .is_ok()
    }

    /// Keeps the running image.
    pub fn confirm(&mut self) {
        let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
        let _ = OtaUpdater::new(&mut self.flash, &mut table)
            .and_then(|mut ota| ota.set_current_ota_state(OtaImageState::Valid));
    }

    /// Marks the running image bad and boots the other next. The caller
    /// restarts. (The bootloader espflash flashes cannot roll back by
    /// itself; the device core decides, and this does it.)
    pub fn roll_back(&mut self) {
        let mut table = [0u8; PARTITION_TABLE_MAX_LEN];
        let _ = OtaUpdater::new(&mut self.flash, &mut table).and_then(|mut ota| {
            ota.set_current_ota_state(OtaImageState::Invalid)?;
            ota.activate_next_partition()?;
            ota.set_current_ota_state(OtaImageState::Valid)
        });
    }

    /// Stores the device's state and the time. A failure is not reported:
    /// the previous copy stays in place and the next save tries again.
    pub fn save(&mut self, state: &State, time: Option<u64>) {
        let state = state.to_bytes();
        let slots = self.layout().state;
        self.newest = self.write_record(STATE_MAGIC, slots, self.newest, &state, time);
    }
}

/// See [`Storage::own_data`].
pub struct OwnData<'a>(&'a mut Storage);

impl hs_device::Flash for OwnData<'_> {
    fn len(&self) -> u32 {
        if self.0.own { OWN_DATA.1 * SECTOR } else { 0 }
    }

    fn read(&mut self, at: u32, out: &mut [u8]) -> bool {
        let at = OWN_DATA.0 * SECTOR + at;
        self.0
            .with_partition(|partition| partition.read(at, out).is_ok())
            .unwrap_or(false)
    }

    fn erase(&mut self, at: u32) -> bool {
        let at = OWN_DATA.0 * SECTOR + at;
        self.0
            .with_partition(|partition| partition.erase(at, at + SECTOR).is_ok())
            .unwrap_or(false)
    }

    fn write(&mut self, at: u32, bytes: &[u8]) -> bool {
        let at = OWN_DATA.0 * SECTOR + at;
        self.0
            .with_partition(|partition| partition.write(at, bytes).is_ok())
            .unwrap_or(false)
    }
}
