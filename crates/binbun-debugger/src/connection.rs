//! The connection to a stub: requests and their replies, acknowledgements
//! until no-ack mode, resends, the interrupt byte, deadlines, and a cap on
//! every packet the stub sends.
//!
//! `gdb-remote` frames and parses; this module owns the stream and its
//! timing. All-stop mode only: while the program runs, the stub's next
//! packet is a stop reply (console output aside), and the only byte sent
//! is the interrupt (a request then was eaten a byte at a time and a later
//! interrupt got no stop, `research/debug-agents-design.md` §1).

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use gdb_remote::Request;
use gdb_remote::features::{self, Feature};
use gdb_remote::frame::{self, Corruption, Decoder, Frame};
use gdb_remote::hex;
use gdb_remote::request::XferRead;
use gdb_remote::stop::StopReply;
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
/// The bytes read from the stream at a time.
const READ_CHUNK: usize = 4096;
/// The bytes of a packet an error message quotes.
const QUOTED: usize = 64;

type Result<T, E = Error> = std::result::Result<T, E>;

/// What the stub said at the handshake.
#[derive(Clone, Debug)]
pub struct Handshake {
    /// The `qSupported` reply, its features checked.
    supported: Vec<u8>,
    no_ack: bool,
    stop: Vec<u8>,
}

impl Handshake {
    /// The stub's features (none if it does not know `qSupported`).
    pub fn features(&self) -> Vec<Feature<'_>> {
        // Checked when the handshake read them.
        features::parse_list(&self.supported).unwrap_or_default()
    }

    /// Whether the stub says `name+`.
    pub fn supports(&self, name: &str) -> bool {
        features::supports(&self.features(), name)
    }

    /// The value of the stub's feature `name` (`PacketSize`), if it gave
    /// one.
    pub fn value(&self, name: &str) -> Option<&str> {
        features::value(&self.features(), name)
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
    decoder: Decoder,
    /// Frames read and not yet taken: at most one read's worth.
    frames: VecDeque<Frame>,
    limit: usize,
    no_ack: bool,
    running: bool,
    /// Replies still owed to requests that timed out after the stub had
    /// them: the next ones that come are theirs, and dropped.
    stale: usize,
    output: Output,
}

impl<S: Read + Write + AsFd> Connection<S> {
    /// A connection over `stream`, in acknowledgement mode, accepting
    /// packet bodies of up to `limit` bytes ([`MAX_PACKET`] at most).
    pub fn new(stream: S, limit: usize) -> Self {
        let limit = limit.min(MAX_PACKET);
        Self {
            stream,
            decoder: Decoder::with_limit(limit),
            frames: VecDeque::new(),
            limit,
            no_ack: false,
            running: false,
            stale: 0,
            output: Output::default(),
        }
    }

    /// The longest packet body accepted.
    pub fn limit(&self) -> usize {
        self.limit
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
        let (size, offers_no_ack) = {
            let features = features::parse_list(&supported)
                .map_err(|error| Error::Protocol(format!("qSupported reply: {error}")))?;
            let size = features::value(&features, "PacketSize")
                .map(|size| {
                    hex::read_number(size.as_bytes())
                        .map_err(|_| unexpected("PacketSize", size.as_bytes()))
                })
                .transpose()?;
            (size, features::supports(&features, "QStartNoAckMode"))
        };
        if let Some(size) = size {
            self.limit = self.limit.min(usize::try_from(size).unwrap_or(usize::MAX));
            // Nothing is in flight between a reply and the next request.
            self.decoder = Decoder::with_limit(self.limit);
        }
        if offers_no_ack {
            let reply = self.exchange(&Request::StartNoAckMode, deadline)?;
            self.no_ack = reply == b"OK";
        }
        let stop = self.exchange(&Request::HaltReason, deadline)?;
        check_stop(&stop)?;
        Ok(Handshake {
            supported,
            no_ack: self.no_ack,
            stop,
        })
    }

    /// Sends `request` and returns its reply's body, within `timeout`.
    /// Console output before the reply is collected ([`Self::take_output`]),
    /// except after `x`, whose binary reply may itself start with `O`.
    ///
    /// # Errors
    ///
    /// [`Error::Running`] while the program runs; [`Error::Timeout`] if no
    /// reply came in time (a late one is dropped when it comes);
    /// [`Error::Protocol`] for a packet past the limit, a packet refused
    /// or damaged too many times, or a damaged one in no-ack mode;
    /// [`Error::Lost`] if the stub hung up; [`Error::Io`] else.
    pub fn request(&mut self, request: &Request<'_>, timeout: Duration) -> Result<Vec<u8>> {
        self.exchange(request, deadline(timeout))
    }

    /// Sends a request that resumes the program (`vCont`, `c`, `s`)
    /// without waiting for a reply: the program runs until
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
        if !matches!(
            request,
            Request::Resume(_) | Request::Continue(_) | Request::Step(_)
        ) {
            return Err(Error::Misuse("not a request that resumes the program"));
        }
        self.send(request, deadline(ACK_TIMEOUT))?;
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
        let body = match self.reply(deadline(timeout), true) {
            Ok(body) => body,
            Err(Error::Timeout) => return Ok(None),
            Err(error) => return Err(error),
        };
        self.running = false;
        check_stop(&body)?;
        Ok(Some(body))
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
        // The reply's `m` or `l` and the window's escaped data.
        let window = u64::try_from(self.limit.saturating_sub(1).max(1)).unwrap_or(u64::MAX);
        let mut data = Vec::new();
        loop {
            let request = Request::XferRead(XferRead {
                object,
                annex,
                offset: u64::try_from(data.len()).unwrap_or(u64::MAX),
                length: window,
            });
            let reply = self.exchange(&request, deadline)?;
            let (more, escaped) = match reply.split_first() {
                Some((b'm', escaped)) => (true, escaped),
                Some((b'l', escaped)) => (false, escaped),
                _ => return Err(unexpected(&format!("qXfer:{object}:read:{annex}"), &reply)),
            };
            let before = data.len();
            frame::unescape(&mut data, escaped).map_err(|error| {
                Error::Protocol(format!("qXfer:{object}:read:{annex}: {error}"))
            })?;
            if data.len() > total_limit {
                return Err(Error::Protocol(format!(
                    "qXfer:{object}:read:{annex} is longer than {total_limit} bytes"
                )));
            }
            if !more {
                return Ok(data);
            }
            if data.len() == before {
                return Err(Error::Protocol(format!(
                    "qXfer:{object}:read:{annex} sent an empty window before its end"
                )));
            }
        }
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
        self.send(request, deadline)?;
        let output = !matches!(request, Request::ReadMemoryBinary { .. });
        let reply = self.reply(deadline, output);
        if matches!(reply, Err(Error::Timeout)) {
            self.stale += 1;
        }
        reply
    }

    /// Sends `request` and, before no-ack mode, waits for its `+`, sending
    /// it again on `-`.
    fn send(&mut self, request: &Request<'_>, deadline: Option<Instant>) -> Result<()> {
        let mut body = Vec::new();
        request.write(&mut body);
        let mut packet = Vec::new();
        frame::write_packet(&mut packet, &body);
        if self.no_ack {
            return self.write(&packet);
        }
        for _ in 0..=RESENDS {
            self.write(&packet)?;
            if self.acknowledged(deadline)? {
                return Ok(());
            }
        }
        Err(Error::Protocol(format!(
            "the stub refused a packet {} times",
            RESENDS + 1
        )))
    }

    /// Whether the stub acknowledged the packet just sent: `+`, or a
    /// packet of its own (its reply, the `+` lost), kept for
    /// [`Self::receive`]; not on `-`.
    fn acknowledged(&mut self, deadline: Option<Instant>) -> Result<bool> {
        loop {
            match self.next_frame(deadline)? {
                Frame::Ack => return Ok(true),
                Frame::Nack => return Ok(false),
                frame @ (Frame::Packet(_) | Frame::Corrupt(_)) => {
                    self.frames.push_front(frame);
                    return Ok(true);
                }
                Frame::Interrupt | Frame::Notification(_) => {}
            }
        }
    }

    /// The next reply: console output collected if `output`, replies owed
    /// to requests that timed out dropped.
    fn reply(&mut self, deadline: Option<Instant>, output: bool) -> Result<Vec<u8>> {
        loop {
            let body = self.receive(deadline)?;
            if output
                && body.first() == Some(&b'O')
                && let Ok(StopReply::Output(data)) = StopReply::parse(&body)
            {
                self.collect(&data);
            } else if self.stale > 0 {
                self.stale -= 1;
            } else {
                return Ok(body);
            }
        }
    }

    /// The next packet, answered `+`, a damaged one `-` before no-ack mode.
    fn receive(&mut self, deadline: Option<Instant>) -> Result<Vec<u8>> {
        let mut damaged = 0;
        loop {
            match self.next_frame(deadline)? {
                Frame::Packet(body) => {
                    self.acknowledge()?;
                    return Ok(body);
                }
                Frame::Corrupt(Corruption::TooLong) => {
                    // Received whole, and refused: not to be sent again.
                    self.acknowledge()?;
                    return Err(Error::Protocol(format!(
                        "the stub sent a packet longer than {} bytes",
                        self.limit
                    )));
                }
                Frame::Corrupt(corruption) => {
                    if self.no_ack {
                        return Err(Error::Protocol(format!(
                            "the stub sent a damaged packet in no-ack mode ({})",
                            describe(&corruption)
                        )));
                    }
                    damaged += 1;
                    if damaged > RESENDS {
                        return Err(Error::Protocol(format!(
                            "the stub sent a damaged packet {damaged} times ({})",
                            describe(&corruption)
                        )));
                    }
                    self.write(&[frame::NACK])?;
                }
                Frame::Ack | Frame::Nack | Frame::Interrupt | Frame::Notification(_) => {}
            }
        }
    }

    /// Answers a packet received `+`, before no-ack mode.
    fn acknowledge(&mut self) -> Result<()> {
        if self.no_ack {
            Ok(())
        } else {
            self.write(&[frame::ACK])
        }
    }

    fn collect(&mut self, data: &[u8]) {
        let room = OUTPUT_CAP.saturating_sub(self.output.data.len());
        let kept = data.get(..room).unwrap_or(data);
        self.output.data.extend_from_slice(kept);
        self.output.dropped = self.output.dropped.saturating_add(data.len() - kept.len());
    }

    /// The next frame, read from the stream if none is waiting.
    fn next_frame(&mut self, deadline: Option<Instant>) -> Result<Frame> {
        loop {
            if let Some(frame) = self.frames.pop_front() {
                return Ok(frame);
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
            self.frames.extend(self.decoder.decode(bytes));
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

    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush())
            .map_err(lost_or_io)
    }
}

/// When `timeout` from now ends (none: too far to say, forever).
fn deadline(timeout: Duration) -> Option<Instant> {
    Instant::now().checked_add(timeout)
}

/// `body` checked as a stop reply, not output.
fn check_stop(body: &[u8]) -> Result<()> {
    match StopReply::parse(body) {
        Ok(
            StopReply::Signal(_)
            | StopReply::Exited { .. }
            | StopReply::Terminated { .. }
            | StopReply::ThreadExited { .. }
            | StopReply::NoResumed,
        ) => Ok(()),
        Ok(StopReply::Output(_)) | Err(_) => Err(unexpected("a stop reply", body)),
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

fn describe(corruption: &Corruption) -> &'static str {
    match corruption {
        Corruption::Checksum { .. } => "a wrong checksum",
        Corruption::Digits => "a checksum not in hexadecimal",
        Corruption::RunLength => "a malformed run",
        Corruption::TooLong => "too long",
    }
}
