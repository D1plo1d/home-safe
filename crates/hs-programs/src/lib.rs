//! Programs that run on a device and can be replaced while it runs.
//!
//! A program is a WebAssembly module. The device keeps up to one per
//! [`Channel`] (stable and beta), runs the one on the channel it follows,
//! and can change to a new version, or to the other channel, between two
//! requests: there is no moment at which a request finds nothing to answer
//! it.
//!
//! # What a program is
//!
//! A module that exports:
//!
//! | Export | Type | Meaning |
//! |---|---|---|
//! | `memory` | memory | where requests and responses are passed |
//! | `hs_alloc` | `(len: i32) -> i32` | room for `len` bytes; returns where |
//! | `hs_handle` | `(ptr: i32, len: i32) -> i64` | answer a request; returns `ptr << 32 \| len` of the response |
//! | `hs_save` (optional) | `() -> i64` | the program's state, as `ptr << 32 \| len` |
//! | `hs_restore` (optional) | `(ptr: i32, len: i32) -> i32` | take over a state; returns 0 if it could |
//!
//! and may import from module `hs`:
//!
//! | Import | Type | Meaning |
//! |---|---|---|
//! | `output_get` | `() -> i32` | the device's switched output, 0 or 1 |
//! | `output_set` | `(on: i32)` | switch it |
//!
//! # Replacing a running program
//!
//! The new module is instantiated beside the old one. If the old one can
//! save its state and the new one can restore it, the state is handed
//! over. Only when all of that has worked does the new program take the
//! old one's place. If anything fails (the module is not valid, it traps,
//! it will not take the state) the old program carries on as if nothing
//! had happened.
//!
//! # What a program cannot do
//!
//! It runs in an interpreter with no access to anything but its own memory
//! and the two imports above. Each call gets a fixed amount of work
//! ([`FUEL_PER_CALL`]) and the program a fixed amount of memory
//! ([`MAX_MEMORY_BYTES`]); a program that exceeds either is stopped and the
//! call fails.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

use hs_crypto::kdf::sha256;
use wasmi::{
    Caller, Config, Engine, Instance, Linker, Memory, Module, Store, StoreLimits,
    StoreLimitsBuilder, TypedFunc,
};

/// How much work one call may do, in the interpreter's units (roughly one
/// per instruction).
pub const FUEL_PER_CALL: u64 = 2_000_000;
/// The most memory a program may have.
pub const MAX_MEMORY_BYTES: usize = 256 * 1024;
/// The longest response a program may give.
pub const MAX_RESPONSE_LEN: usize = 16 * 1024;

/// Which line of releases a program belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    /// What a device follows unless told otherwise.
    Stable,
    /// Newer, less proven.
    Beta,
}

impl Channel {
    /// The channel for a byte on the wire.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Stable),
            1 => Some(Self::Beta),
            _ => None,
        }
    }

    /// The byte for this channel on the wire.
    pub fn to_byte(self) -> u8 {
        self as u8
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// Why something to do with a program failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not a WebAssembly module this runtime accepts, or the
    /// module does not have the exports a program needs.
    NotAProgram,
    /// The program stopped: it trapped, ran out of its allowance of work or
    /// memory, or returned something that makes no sense.
    Failed,
    /// The new program would not take over the old one's state.
    StateRefused,
    /// There is no program on that channel.
    Missing,
}

/// What a program can see and change of the device.
struct Host {
    output: bool,
    limits: StoreLimits,
}

/// A program that has been started.
struct Running {
    store: Store<Host>,
    memory: Memory,
    alloc: TypedFunc<i32, i32>,
    handle: TypedFunc<(i32, i32), i64>,
    save: Option<TypedFunc<(), i64>>,
    restore: Option<TypedFunc<(i32, i32), i32>>,
}

impl Running {
    fn start(engine: &Engine, wasm: &[u8]) -> Result<Self, Error> {
        let module = Module::new(engine, wasm).map_err(|_| Error::NotAProgram)?;
        let mut linker = <Linker<Host>>::new(engine);
        linker
            .func_wrap("hs", "output_get", |caller: Caller<'_, Host>| -> i32 {
                i32::from(caller.data().output)
            })
            .and_then(|linker| {
                linker.func_wrap(
                    "hs",
                    "output_set",
                    |mut caller: Caller<'_, Host>, on: i32| {
                        caller.data_mut().output = on != 0;
                    },
                )
            })
            .map_err(|_| Error::NotAProgram)?;

        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_MEMORY_BYTES)
            .instances(1)
            .memories(1)
            .tables(1)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(
            engine,
            Host {
                output: false,
                limits,
            },
        );
        store.limiter(|host| &mut host.limits);
        store.set_fuel(FUEL_PER_CALL).map_err(|_| Error::Failed)?;
        // A start function runs here, under the same allowance as a call.
        let instance: Instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|_| Error::NotAProgram)?;

        let memory = instance
            .get_memory(&store, "memory")
            .ok_or(Error::NotAProgram)?;
        let alloc = instance
            .get_typed_func(&store, "hs_alloc")
            .map_err(|_| Error::NotAProgram)?;
        let handle = instance
            .get_typed_func(&store, "hs_handle")
            .map_err(|_| Error::NotAProgram)?;
        let save = instance.get_typed_func(&store, "hs_save").ok();
        let restore = instance.get_typed_func(&store, "hs_restore").ok();
        Ok(Self {
            store,
            memory,
            alloc,
            handle,
            save,
            restore,
        })
    }

    /// Copies `bytes` into the program's memory and returns where.
    fn give(&mut self, bytes: &[u8]) -> Result<i32, Error> {
        let len = i32::try_from(bytes.len()).map_err(|_| Error::Failed)?;
        let ptr = self
            .alloc
            .call(&mut self.store, len)
            .map_err(|_| Error::Failed)?;
        self.memory
            .write(&mut self.store, ptr as u32 as usize, bytes)
            .map_err(|_| Error::Failed)?;
        Ok(ptr)
    }

    /// Reads the bytes a program returned as `ptr << 32 | len`.
    fn take(&self, packed: i64) -> Result<Vec<u8>, Error> {
        let ptr = (packed as u64 >> 32) as usize;
        let len = (packed as u64 & 0xffff_ffff) as usize;
        if len > MAX_RESPONSE_LEN {
            return Err(Error::Failed);
        }
        let mut out = alloc::vec![0u8; len];
        self.memory
            .read(&self.store, ptr, &mut out)
            .map_err(|_| Error::Failed)?;
        Ok(out)
    }

    fn refuel(&mut self) -> Result<(), Error> {
        self.store
            .set_fuel(FUEL_PER_CALL)
            .map_err(|_| Error::Failed)
    }

    fn call(&mut self, output: &mut bool, request: &[u8]) -> Result<Vec<u8>, Error> {
        self.refuel()?;
        self.store.data_mut().output = *output;
        let ptr = self.give(request)?;
        let packed = self
            .handle
            .call(&mut self.store, (ptr, request.len() as i32))
            .map_err(|_| Error::Failed)?;
        let response = self.take(packed)?;
        // Only a call that ran to the end changes the device.
        *output = self.store.data().output;
        Ok(response)
    }

    fn save(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Some(save) = self.save else {
            return Ok(None);
        };
        self.refuel()?;
        let packed = save.call(&mut self.store, ()).map_err(|_| Error::Failed)?;
        self.take(packed).map(Some)
    }

    fn restore(&mut self, state: &[u8]) -> Result<(), Error> {
        let Some(restore) = self.restore else {
            // A program that keeps no state has nothing to take over.
            return Ok(());
        };
        self.refuel()?;
        let ptr = self.give(state).map_err(|_| Error::StateRefused)?;
        match restore.call(&mut self.store, (ptr, state.len() as i32)) {
            Ok(0) => Ok(()),
            _ => Err(Error::StateRefused),
        }
    }
}

/// A program as installed: its bytes and their hash.
struct Installed {
    wasm: Vec<u8>,
    hash: [u8; 32],
}

/// The programs on a device and the one that is running.
pub struct Programs {
    engine: Engine,
    installed: [Option<Installed>; 2],
    following: Channel,
    running: Option<Running>,
}

impl Default for Programs {
    fn default() -> Self {
        Self::new()
    }
}

impl Programs {
    /// A device with no programs, following the stable channel.
    pub fn new() -> Self {
        let mut config = Config::default();
        config.consume_fuel(true);
        Self {
            engine: Engine::new(&config),
            installed: [None, None],
            following: Channel::Stable,
            running: None,
        }
    }

    /// The channel the device follows.
    pub fn following(&self) -> Channel {
        self.following
    }

    /// The hash of the program installed on a channel, if there is one.
    pub fn hash(&self, channel: Channel) -> Option<[u8; 32]> {
        self.installed[channel.index()].as_ref().map(|p| p.hash)
    }

    /// The bytes of the program installed on a channel, for storing.
    pub fn bytes(&self, channel: Channel) -> Option<&[u8]> {
        self.installed[channel.index()]
            .as_ref()
            .map(|p| &p.wasm[..])
    }

    /// Whether a program is running.
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Starts `wasm` and, if it can take over from what is running, puts
    /// it in its place. On failure nothing has changed.
    fn replace_running(&mut self, wasm: &[u8]) -> Result<(), Error> {
        let mut next = Running::start(&self.engine, wasm)?;
        if let Some(current) = &mut self.running {
            // A program that cannot say what its state is hands nothing
            // over; one that fails while saying it stops the change.
            if let Some(state) = current.save()? {
                next.restore(&state)?;
            }
        }
        self.running = Some(next);
        Ok(())
    }

    /// Installs a program on a channel. If the device follows that channel,
    /// the new program takes over from the running one, with its state.
    ///
    /// On failure the device is exactly as it was: the old program is still
    /// installed and still running.
    pub fn install(&mut self, channel: Channel, wasm: Vec<u8>) -> Result<(), Error> {
        if channel == self.following {
            self.replace_running(&wasm)?;
        } else {
            // Not run yet, but refuse now what could never start.
            Running::start(&self.engine, &wasm)?;
        }
        self.installed[channel.index()] = Some(Installed {
            hash: sha256(&[&wasm]),
            wasm,
        });
        Ok(())
    }

    /// Changes the channel the device follows, handing the running
    /// program's state to the program on the new channel. On failure the
    /// device stays on its channel with its program running.
    pub fn follow(&mut self, channel: Channel) -> Result<(), Error> {
        if channel == self.following {
            return Ok(());
        }
        let installed = self.installed[channel.index()]
            .take()
            .ok_or(Error::Missing)?;
        let result = self.replace_running(&installed.wasm);
        self.installed[channel.index()] = Some(installed);
        result?;
        self.following = channel;
        Ok(())
    }

    /// Passes a request to the running program and returns its response.
    /// `output` is the device's switched output, which the program may read
    /// and change.
    ///
    /// A program that fails a call keeps running: the next call starts with
    /// a fresh allowance.
    pub fn call(&mut self, output: &mut bool, request: &[u8]) -> Result<Vec<u8>, Error> {
        self.running
            .as_mut()
            .ok_or(Error::Missing)?
            .call(output, request)
    }
}
