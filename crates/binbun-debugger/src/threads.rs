//! The program's threads: `qXfer:threads:read` where the stub offers it,
//! else `qfThreadInfo` and `qsThreadInfo`.

use gdb_remote::reply::ThreadLister;
use gdb_remote::thread::ThreadId;
use gdb_remote::xfer::{Threads, XferError};

use crate::Error;
use crate::target::{Target, unexpected_reply};

type Result<T, E = Error> = std::result::Result<T, E>;

/// The most bytes of thread list read.
pub const THREADS_LIMIT: usize = 4 << 20;
/// The most `qsThreadInfo` requests in one listing.
const THREAD_PARTS: usize = 1 << 16;

/// A thread of the program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Thread {
    /// Its id (`p<pid>.<tid>` with `multiprocess`).
    pub id: ThreadId,
    /// Its name, if the stub gives it.
    pub name: Option<String>,
    /// The core it last ran on, if the stub gives it.
    pub core: Option<u64>,
}

impl Target {
    /// The program's threads at the current stop.
    ///
    /// # Errors
    ///
    /// [`Error::Protocol`] if the list does not read, or never ends;
    /// [`Error::Running`], [`Error::Exited`]; else the connection's.
    pub fn threads(&mut self) -> Result<Vec<Thread>> {
        self.stopped()?;
        if self.supports("qXfer:threads:read") {
            let xml = self.read_xfer("threads", "", THREADS_LIMIT)?;
            let xml = std::str::from_utf8(&xml)
                .map_err(|_| Error::Protocol("the thread list is not UTF-8".to_owned()))?;
            let threads = Threads::parse(xml)
                .map_err(|error| Error::Protocol(format!("the thread list: {error}")))?;
            return Ok(threads
                .threads
                .into_iter()
                .map(|thread| Thread {
                    id: thread.id,
                    name: thread.name,
                    core: thread.core,
                })
                .collect());
        }
        let mut lister = ThreadLister::new(THREAD_PARTS);
        while let Some(request) = lister.next() {
            let reply = self.exchange(&request)?;
            if let Err(error) = lister.feed(&reply) {
                let what = request.name();
                return Err(match error {
                    XferError::Unexpected(unexpected) => unexpected_reply(what, unexpected),
                    XferError::Malformed(error) => {
                        Error::Protocol(format!("{what} reply: {error}"))
                    }
                    XferError::TooLong { .. } => Error::Protocol(format!(
                        "the thread list did not end in {THREAD_PARTS} parts"
                    )),
                    XferError::NoProgress | _ => Error::Protocol(format!("{what}: {error}")),
                });
            }
        }
        Ok(lister
            .finish()
            .into_iter()
            .map(|id| Thread {
                id,
                name: None,
                core: None,
            })
            .collect())
    }
}
