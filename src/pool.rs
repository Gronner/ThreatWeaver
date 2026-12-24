//! The threads that analyses and reports run on.
//!
//! rayon starts its global pool once per process and can't start it again. A fork
//! copies only the calling thread, so a forked process would wait forever for
//! threads that it doesn't have. It gets a pool of its own for each call.

use std::process;
use std::sync::OnceLock;

use rayon::{ThreadPoolBuildError, ThreadPoolBuilder};

/// The process that loaded the native module.
static LOADED_IN: OnceLock<u32> = OnceLock::new();

/// Rust gives a thread 2 MiB, but the main thread, on which a call runs in a
/// process that wasn't forked, usually has 8.
const STACK_SIZE: usize = 8 * 1024 * 1024;

/// Remember the current process. A process that is forked later isn't it.
pub fn remember_process() {
    LOADED_IN.get_or_init(process::id);
}

/// Run `work` where the threads it needs exist.
///
/// Fails only in a forked process, if its threads can't be started.
pub fn run<T: Send>(work: impl FnOnce() -> T + Send) -> Result<T, ThreadPoolBuildError> {
    if *LOADED_IN.get_or_init(process::id) == process::id() {
        return Ok(work());
    }
    let pool = ThreadPoolBuilder::new().stack_size(STACK_SIZE).build()?;
    Ok(pool.install(work))
}
