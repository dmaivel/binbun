//! The connection to a stub: requests and their replies, acknowledgements
//! until no-ack mode, resends, the interrupt byte, deadlines, and a cap on
//! every packet the stub sends.
//!
//! `gdb-remote` frames, acknowledges and pairs (a [`Client`] over a
//! [`Link`] with this crate's [`POLICY`]); this module owns the stream and
//! its timing. All-stop mode only: while the program runs, the stub's next
//! packet is a stop reply (console output aside), and the only byte sent
//! is the interrupt (a request then was eaten a byte at a time and a later
//! interrupt got no stop, `research/debug-agents-design.md` §1).

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use gdb_remote::Request;
use gdb_remote::client::{Busy, Client, ClientEvent};
use gdb_remote::features::{Feature, Features};
use gdb_remote::frame;
use gdb_remote::link::{EarlyReply, GiveUp, Link, NoAckDamaged, Policy};
use gdb_remote::stop::StopReply;
use gdb_remote::xfer::{self, Reader, XferError};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;

use crate::Error;

/// The longest packet body accepted whatever the stub's `PacketSize` (16
/// MiB, runs expanded).
pub const MAX_PACKET: usize = 16 << 20;
/// The most console output kept between two [`Connection::take_output`]
/// calls (1 MiB); the rest is counted as dropped.
pub const OUTPUT_CAP: usize = 1 << 20;
/// How long [`Connection::resume`] waits for the stub's `+` before no-ack
/// mode.
pub const ACK_TIMEOUT: Duration = Duration::from_secs(5);
/// How many times a packet is sent again on `-`, and how many damaged
/// packets in a row are answered `-`, before the stub is said to break
/// the protocol.
const RESENDS: usize = 3;
/// What the link does where the protocol leaves it to the client: GDB's
/// rules (a packet sent again on `-` while its `+` is awaited, [`RESENDS`]
/// times; every damaged frame answered `-`, [`RESENDS`] in a row; a packet
/// past the limit answered `+`, as it came whole and sent again would be as
/// long, then an error), but a packet before the `+` is the reply (the `+`
/// lost), the next damaged frame after the row an error unanswered, any
/// damaged frame an error in no-ack mode, when nothing can ask for it
/// again, and notifications dropped.
pub const POLICY: Policy = Policy::GDB
    .with_resends(Some(RESENDS))
    .with_damaged_in_a_row(Some(RESENDS))
    .with_early_reply(EarlyReply::Ack)
    .with_give_up(GiveUp::Unanswered)
    .with_no_ack_damaged(NoAckDamaged::Fail)
    .with_notifications(false);
/// The bytes read from the stream at a time.
const READ_CHUNK: usize = 4096;
/// The bytes of a packet an error message quotes.
const QUOTED: usize = 64;

type Result<T, E = Error> = std::result::Result<T, E>;

/// What the stub said at the handshake.
#[derive(Clone, Debug)]
pub struct Handshake {
    features: Features,
    no_ack: bool,
    stop: Vec<u8>,
}

impl Handshake {
    /// The stub's features (none if it does not know `qSupported`).
    pub fn features(&self) -> &Features {
        &self.features
    }

    /// Whether the stub says `name+`.
    pub fn supports(&self, name: &str) -> bool {
        self.features.supports(name)
    }

    /// The value of the stub's feature `name` (`PacketSize`), if it gave
    /// one.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.features.value(name)
    }

    /// Whether the connection went to no-ack mode.
    pub fn no_ack(&self) -> bool {
        self.no_ack
    }

    /// The body of the stub's reply to `?`: why the program stopped
    /// (`T`, `S`), or that it ended (`W`, `X`).
    pub fn stop(&self) -> &[u8] {
        &self.stop
    }
}

/// Console output (`O` packets) collected since it was last taken.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// The first [`OUTPUT_CAP`] bytes.
    pub data: Vec<u8>,
    /// How many bytes came after those and were dropped.
    pub dropped: usize,
}

impl Output {
    /// Keeps what of `data` fits under [`OUTPUT_CAP`], counts the rest.
    fn collect(&mut self, data: &[u8]) {
        let room = OUTPUT_CAP.saturating_sub(self.data.len());
        let kept = data.get(..room).unwrap_or(data);
        self.data.extend_from_slice(kept);
        self.dropped = self.dropped.saturating_add(data.len() - kept.len());
    }
}

/// Writes the interrupt byte to the stub from any thread, while another
/// waits for the stop it brings ([`Connection::wait_stop`]).
#[derive(Debug)]
pub struct Interrupter {
    stream: File,
}

impl Interrupter {
    /// Sends the interrupt byte.
    ///
    /// # Errors
    ///
    /// The operating system's, if the write fails.
    pub fn interrupt(&self) -> io::Result<()> {
        (&self.stream).write_all(&[frame::INTERRUPT])
    }
}

/// A connection to a stub over `S` (the pty's master in use, any stream
/// with a file descriptor in tests).
#[derive(Debug)]
pub struct Connection<S> {
    stream: S,
    client: Client,
    /// Events read and not yet taken: at most one read's worth. The client
    /// reads a whole read at once, so its state can be ahead of what was
    /// taken: a stop it read may wait here.
    events: VecDeque<ClientEvent>,
    /// What the client asks written to the stub: a request, `+`, `-`, a
    /// packet again.
    out: Vec<u8>,
    /// Resumed, and its stop not yet taken.
    running: bool,
    output: Output,
}

impl<S: Read + Write + AsFd> Connection<S> {
    /// A connection over `stream`, in acknowledgement mode, accepting
    /// packet bodies of up to `limit` bytes ([`MAX_PACKET`] at most).
    pub fn new(stream: S, limit: usize) -> Self {
        Self {
            stream,
            client: Client::new(Link::new(limit.min(MAX_PACKET), POLICY)),
            events: VecDeque::new(),
            out: Vec::new(),
            running: false,
            output: Output::default(),
        }
    }

    /// The longest packet body accepted.
    pub fn limit(&self) -> usize {
        self.client.link().limit()
    }

    /// Whether the program runs: resumed, and its stop not yet received.
    pub fn is_running(&self) -> bool {
        self.running
    }

    /// The handshake: `qSupported` with `ours`, the stub's `PacketSize`
    /// lowering the limit, `QStartNoAckMode` if the stub offers it, and
    /// `?`, all within `timeout`.
    ///
    /// # Errors
    ///
    /// [`Error::Protocol`] if the stub's features or its stop reply do not
    /// read; else as [`Connection::request`].
    pub fn handshake(&mut self, ours: &[Feature<'_>], timeout: Duration) -> Result<Handshake> {
        let deadline = deadline(timeout);
        let supported = self.exchange(&Request::Supported(ours.to_vec()), deadline)?;
        let features = Features::parse(&supported)
            .map_err(|error| Error::Protocol(format!("qSupported reply: {error}")))?;
        if let Some(size) = features.packet_size() {
            let size = size.map_err(|_| {
                unexpected(
                    "PacketSize",
                    features.value("PacketSize").unwrap_or_default().as_bytes(),
                )
            })?;
            // Nothing is in flight between a reply and the next request.
            let limit = self.limit().min(size);
            self.client.link_mut().set_limit(limit);
        }
        if features.supports("QStartNoAckMode") {
            let reply = self.exchange(&Request::StartNoAckMode, deadline)?;
            if reply == b"OK" {
                self.client.link_mut().start_no_ack();
            }
        }
        let stop = self.exchange(&Request::HaltReason, deadline)?;
        check_stop(&stop)?;
        Ok(Handshake {
            features,
            no_ack: self.client.link().no_ack(),
            stop,
        })
    }

    /// Sends `request` and returns its reply's body, within `timeout`.
    /// Console output before the reply is collected ([`Self::take_output`]),
    /// except after `x`, whose binary reply may itself start with `O`.
    ///
    /// # Errors
    ///
    /// [`Error::Running`] while the program runs; [`Error::Misuse`] for a
    /// request that resumes it ([`Self::resume`]); [`Error::Timeout`] if no
    /// reply came in time (a late one is dropped when it comes);
    /// [`Error::Protocol`] for a packet past the limit, a packet refused
    /// or damaged too many times, or a damaged one in no-ack mode;
    /// [`Error::Lost`] if the stub hung up; [`Error::Io`] else.
    pub fn request(&mut self, request: &Request<'_>, timeout: Duration) -> Result<Vec<u8>> {
        self.exchange(request, deadline(timeout))
    }

    /// Sends a request that resumes the program (`vCont`, `c`, `s`, `C`,
    /// `S`) without waiting for a reply: the program runs until
    /// [`Self::wait_stop`] returns its stop.
    ///
    /// # Errors
    ///
    /// [`Error::Running`] while the program runs; [`Error::Misuse`] for a
    /// request that does not resume; else as
    /// [`Self::request`], the stub's `+` awaited for [`ACK_TIMEOUT`].
    pub fn resume(&mut self, request: &Request<'_>) -> Result<()> {
        if self.running {
            return Err(Error::Running);
        }
        self.client
            .resume(request, &mut self.out)
            .map_err(|busy| busy_error(busy, "not a request that resumes the program"))?;
        if let Err(error) = self
            .flush()
            .and_then(|()| self.await_ack(deadline(ACK_TIMEOUT)))
        {
            // Not resumed: not written, or not acknowledged (only in
            // acknowledgement mode is a `+` awaited), the stub has no resume
            // to answer.
            self.client.cancel();
            return Err(error);
        }
        self.running = true;
        Ok(())
    }

    /// The body of the stop reply ending the run (`T`, `S`, `W`, `X`, `w`,
    /// `N`), or `None` if none came within `timeout` and the program still
    /// runs. Console output before it is collected.
    ///
    /// # Errors
    ///
    /// [`Error::Misuse`] if the program is not running;
    /// [`Error::Protocol`] if the stub answers what is not a stop reply
    /// (an error refusing the resume: the program is then stopped); else
    /// as [`Self::request`].
    pub fn wait_stop(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>> {
        if !self.running {
            return Err(Error::Misuse("the program is not running"));
        }
        let deadline = deadline(timeout);
        loop {
            let event = match self.next_event(deadline) {
                Ok(event) => event,
                Err(Error::Timeout) => return Ok(None),
                Err(error) => return Err(error),
            };
            match event {
                ClientEvent::Stop(body) => {
                    self.running = false;
                    return Ok(Some(body));
                }
                // An error or the empty reply refusing the resume, or a
                // packet that is no stop: either way it ends the run.
                ClientEvent::Reply(body) | ClientEvent::NotAStop(body) => {
                    let _ = self.client.set_running(false);
                    self.running = false;
                    return Err(unexpected("a stop reply", &body));
                }
                ClientEvent::Failed(error) => return Err(Error::Protocol(error.to_string())),
                ClientEvent::Output(_)
                | ClientEvent::Unrequested(_)
                | ClientEvent::Notification(_)
                | ClientEvent::Acked
                | _ => {}
            }
        }
    }

    /// A handle writing the interrupt byte from another thread (on a
    /// duplicate of the stream's descriptor).
    ///
    /// # Errors
    ///
    /// The operating system's, if the descriptor cannot be duplicated.
    pub fn interrupter(&self) -> io::Result<Interrupter> {
        Ok(Interrupter {
            stream: File::from(self.stream.as_fd().try_clone_to_owned()?),
        })
    }

    /// Reads `qXfer` object `object`'s `annex` (`features`, `target.xml`)
    /// in windows the limit allows, until the stub says it ended, within
    /// `timeout` in all.
    ///
    /// # Errors
    ///
    /// [`Error::Protocol`] if the object is longer than `total_limit`
    /// bytes, a reply is not a `qXfer` window (an error, or empty: the
    /// stub does not have it), or a window adds nothing yet says more
    /// follows; else as [`Self::request`].
    pub fn read_xfer(
        &mut self,
        object: &str,
        annex: &str,
        total_limit: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let deadline = deadline(timeout);
        let mut reader = Reader::new(object, annex, xfer::window_for(self.limit()), total_limit);
        while let Some(request) = reader.next() {
            let reply = self.exchange(&request, deadline)?;
            if let Err(error) = reader.feed(&reply) {
                let what = format!("qXfer:{object}:read:{annex}");
                return Err(match error {
                    XferError::Unexpected(_) | XferError::Malformed(_) => unexpected(&what, &reply),
                    XferError::TooLong { limit } => {
                        Error::Protocol(format!("{what} is longer than {limit} bytes"))
                    }
                    XferError::NoProgress => {
                        Error::Protocol(format!("{what} sent an empty window before its end"))
                    }
                    _ => Error::Protocol(format!("{what}: {error}")),
                });
            }
        }
        Ok(reader.finish())
    }

    /// The console output collected since the last call.
    pub fn take_output(&mut self) -> Output {
        std::mem::take(&mut self.output)
    }

    /// Sends `request` and returns its reply.
    fn exchange(&mut self, request: &Request<'_>, deadline: Option<Instant>) -> Result<Vec<u8>> {
        if self.running {
            return Err(Error::Running);
        }
        self.client
            .request(request, &mut self.out)
            .map_err(|busy| busy_error(busy, "a request that resumes the program: resume it"))?;
        if let Err(error) = self.flush() {
            // Not written: no reply is owed.
            self.client.cancel();
            return Err(error);
        }
        let reply = self.reply(deadline);
        match &reply {
            // Acknowledged (or sent, in no-ack mode), its reply is owed and
            // dropped when it comes.
            Err(Error::Timeout) => self.client.timed_out(),
            // The stub gone (or the stream failing): none is waited for.
            // Nothing changes once the reply came or the link gave up.
            Err(_) => self.client.cancel(),
            Ok(_) => {}
        }
        reply
    }

    /// The reply awaited.
    fn reply(&mut self, deadline: Option<Instant>) -> Result<Vec<u8>> {
        loop {
            match self.next_event(deadline)? {
                ClientEvent::Reply(body) => return Ok(body),
                ClientEvent::Failed(error) => return Err(Error::Protocol(error.to_string())),
                ClientEvent::Stop(_)
                | ClientEvent::Output(_)
                | ClientEvent::NotAStop(_)
                | ClientEvent::Unrequested(_)
                | ClientEvent::Notification(_)
                | ClientEvent::Acked
                | _ => {}
            }
        }
    }

    /// Before no-ack mode, waits for the stub's `+` to the resume just
    /// sent (or the stop in its place), sending it again on `-`.
    fn await_ack(&mut self, deadline: Option<Instant>) -> Result<()> {
        while self.client.link().awaiting_ack() {
            match self.next_event(deadline)? {
                ClientEvent::Failed(error) => return Err(Error::Protocol(error.to_string())),
                event @ (ClientEvent::Stop(_)
                | ClientEvent::Reply(_)
                | ClientEvent::NotAStop(_)) => {
                    // Its stop, its `+` lost: for `wait_stop`.
                    self.events.push_front(event);
                    return Ok(());
                }
                ClientEvent::Output(_)
                | ClientEvent::Unrequested(_)
                | ClientEvent::Notification(_)
                | ClientEvent::Acked
                | _ => {}
            }
        }
        Ok(())
    }

    /// The next event: read from the stream if none is waiting, what the
    /// client asks written back written, console output collected.
    fn next_event(&mut self, deadline: Option<Instant>) -> Result<ClientEvent> {
        loop {
            if let Some(event) = self.events.pop_front() {
                return Ok(event);
            }
            self.wait_readable(deadline)?;
            let mut buffer = [0; READ_CHUNK];
            let read = loop {
                match self.stream.read(&mut buffer) {
                    Ok(0) => return Err(Error::Lost),
                    Ok(read) => break read,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(lost_or_io(error)),
                }
            };
            let bytes = buffer.get(..read).unwrap_or_default();
            for event in self.client.receive(bytes, &mut self.out) {
                if let ClientEvent::Output(data) = &event {
                    self.output.collect(data);
                } else {
                    self.events.push_back(event);
                }
            }
            self.flush()?;
        }
    }

    /// Waits until the stream has bytes to read, by `deadline` (none:
    /// forever).
    fn wait_readable(&self, deadline: Option<Instant>) -> Result<()> {
        loop {
            // A duration too long for a `timespec` is forever.
            let left = deadline.and_then(|at| {
                Timespec::try_from(at.saturating_duration_since(Instant::now())).ok()
            });
            let mut fds = [PollFd::new(&self.stream, PollFlags::IN)];
            match rustix::event::poll(&mut fds, left.as_ref()) {
                Ok(0) => return Err(Error::Timeout),
                Ok(_) => {
                    let events = fds.first().map_or(PollFlags::empty(), PollFd::revents);
                    if events.contains(PollFlags::IN) {
                        return Ok(());
                    }
                    if events.intersects(PollFlags::HUP | PollFlags::ERR) {
                        return Err(Error::Lost);
                    }
                    if events.contains(PollFlags::NVAL) {
                        return Err(Error::Io(Errno::BADF.into()));
                    }
                }
                Err(Errno::INTR) => {}
                Err(error) => return Err(Error::Io(error.into())),
            }
        }
    }

    /// Writes what the client asked written.
    fn flush(&mut self) -> Result<()> {
        if self.out.is_empty() {
            return Ok(());
        }
        let written = self
            .stream
            .write_all(&self.out)
            .and_then(|()| self.stream.flush())
            .map_err(lost_or_io);
        self.out.clear();
        written
    }
}

/// When `timeout` from now ends (none: too far to say, forever).
fn deadline(timeout: Duration) -> Option<Instant> {
    Instant::now().checked_add(timeout)
}

/// Why the client did not send a request; `misuse` for a request that does
/// not suit the call.
fn busy_error(busy: Busy, misuse: &'static str) -> Error {
    match busy {
        Busy::Running => Error::Running,
        Busy::Misuse => Error::Misuse(misuse),
        // Every reply is taken (or owed, timed out) before the next
        // request.
        Busy::Awaiting => Error::Misuse("a reply is awaited"),
        _ => Error::Misuse("the connection is busy"),
    }
}

/// `body` checked as a stop reply, not output.
fn check_stop(body: &[u8]) -> Result<()> {
    if StopReply::parse(body).is_ok_and(|reply| reply.is_stop()) {
        Ok(())
    } else {
        Err(unexpected("a stop reply", body))
    }
}

/// The stub sent `body` where `what` belonged.
fn unexpected(what: &str, body: &[u8]) -> Error {
    let quoted = body.get(..QUOTED).unwrap_or(body);
    let more = if quoted.len() < body.len() { "..." } else { "" };
    Error::Protocol(format!(
        "expected {what}, got `{}{more}`",
        quoted.escape_ascii()
    ))
}

/// A hang-up (`EIO` on a pty whose slave closed, a reset or broken pipe on
/// a socket) is [`Error::Lost`]; anything else [`Error::Io`].
fn lost_or_io(error: io::Error) -> Error {
    let hung_up = Errno::from_io_error(&error) == Some(Errno::IO)
        || matches!(
            error.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::UnexpectedEof
        );
    if hung_up {
        Error::Lost
    } else {
        Error::Io(error)
    }
}
