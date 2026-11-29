//! The program's threads: `qXfer:threads:read` where the stub offers it,
//! else `qfThreadInfo` and `qsThreadInfo`.

use gdb_remote::Request;
use gdb_remote::reply::ThreadList;
use gdb_remote::thread::ThreadId;
use gdb_remote::xfer::Threads;

use crate::Error;
use crate::target::{Target, data};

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
        let mut threads = Vec::new();
        let mut request = Request::FirstThreads;
        for _ in 0..THREAD_PARTS {
            let reply = self.exchange(&request)?;
            let part = ThreadList::parse(data("qfThreadInfo", &reply)?)
                .map_err(|error| Error::Protocol(format!("qfThreadInfo reply: {error}")))?;
            threads.extend(part.threads.into_iter().map(|id| Thread {
                id,
                name: None,
                core: None,
            }));
            if !part.more {
                return Ok(threads);
            }
            request = Request::NextThreads;
        }
        Err(Error::Protocol(format!(
            "the thread list did not end in {THREAD_PARTS} parts"
        )))
    }
}
