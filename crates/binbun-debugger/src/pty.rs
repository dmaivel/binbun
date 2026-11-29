//! The pseudo-terminal gdbserver speaks RSP on. This process holds its
//! master; gdbserver, a session leader with no terminal, opens the slave
//! by its path and so takes it as its controlling terminal: when the
//! master closes (this process ends, or lets go), the slave hangs up and
//! gdbserver and the program go with it. Both ends raw: no echo, no line
//! editing, and `\x03`, RSP's interrupt, not turned into a signal.
//! With the program on a terminal of its own ([`crate::launch::Stdio`]),
//! that is the session's controlling terminal instead: the master closing
//! ends gdbserver's stream, and gdbserver (`--once`) ends with it.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use rustix::fs::{Mode, OFlags};
use rustix::pty::OpenptFlags;
use rustix::termios::{OptionalActions, tcgetattr, tcsetattr};

/// A pseudo-terminal: its master, the slave's path, and the slave held
/// open until gdbserver has it.
#[derive(Debug)]
pub(crate) struct Pty {
    /// The master: RSP's bytes, both ways.
    pub(crate) master: OwnedFd,
    /// The slave's path (`/dev/pts/N`), gdbserver's COMM.
    pub(crate) path: PathBuf,
    /// The slave, held until gdbserver has opened it: a pty nobody holds
    /// the slave of hangs up its master.
    slave: Option<OwnedFd>,
}

impl Pty {
    /// A new pseudo-terminal, raw, its slave held.
    ///
    /// # Errors
    ///
    /// The system has none to give, or refuses to set it raw.
    pub(crate) fn open() -> io::Result<Self> {
        let master =
            rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
        rustix::pty::grantpt(&master)?;
        rustix::pty::unlockpt(&master)?;
        let path = PathBuf::from(OsString::from_vec(
            rustix::pty::ptsname(&master, Vec::new())?.into_bytes(),
        ));
        // Never this process's controlling terminal: `NOCTTY`.
        let slave = rustix::fs::open(
            &path,
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        raw(&slave)?;
        Ok(Self {
            master,
            path,
            slave: Some(slave),
        })
    }

    /// Lets go of the slave, once gdbserver holds it (it answered).
    pub(crate) fn release_slave(&mut self) {
        self.slave = None;
    }
}

/// Sets the terminal `fd` is raw.
fn raw(fd: impl AsFd) -> io::Result<()> {
    let mut termios = tcgetattr(&fd)?;
    termios.make_raw();
    tcsetattr(&fd, OptionalActions::Now, &termios)?;
    Ok(())
}
