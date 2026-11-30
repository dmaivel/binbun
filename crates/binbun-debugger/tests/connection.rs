//! The connection (and a target, where the stub lacks what gdbserver has)
//! against a scripted stub written with `gdb-remote`'s server side, over a
//! socket pair.

#![cfg(target_os = "linux")]

use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Write};
use std::num::NonZeroU64;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use binbun_debugger::Error;
use binbun_debugger::connection::{Connection, Output};
use binbun_debugger::stop::StopKind;
use binbun_debugger::target::{Options, Target};
use gdb_remote::Request;
use gdb_remote::features::{Feature, Support};
use gdb_remote::frame::{Decoder, Frame, write_packet};
use gdb_remote::reply::XferChunk;
use gdb_remote::request::{Action, ThreadAction, ThreadOp, XferRead};
use gdb_remote::signal::Signal;
use gdb_remote::stop::StopReply;
use gdb_remote::thread::{Id, ThreadId};

/// Long enough for anything that is not meant to time out.
const LONG: Duration = Duration::from_secs(5);
/// What a wait meant to time out waits.
const SHORT: Duration = Duration::from_millis(50);

/// The stub's end: frames read with `gdb-remote`'s decoder, replies written
/// with its writers.
struct Stub {
    stream: UnixStream,
    decoder: Decoder,
    frames: VecDeque<Frame>,
    no_ack: bool,
}

impl Stub {
    /// The next frame; `None` once the client hung up.
    fn frame(&mut self) -> Option<Frame> {
        loop {
            if let Some(frame) = self.frames.pop_front() {
                return Some(frame);
            }
            let mut buffer = [0; 4096];
            let read = self.stream.read(&mut buffer).expect("the stub reads");
            if read == 0 {
                return None;
            }
            let bytes = buffer.get(..read).expect("read within the buffer");
            self.frames.extend(self.decoder.decode(bytes));
        }
    }

    /// The next packet's body, unanswered, the client's `+` skipped;
    /// `None` once the client hung up.
    fn packet(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.frame()? {
                Frame::Packet(body) => return Some(body),
                Frame::Ack => {}
                other @ (Frame::Nack
                | Frame::Interrupt
                | Frame::Notification(_)
                | Frame::Corrupt(_))
                | other => panic!("the stub expected a packet, got {other:?}"),
            }
        }
    }

    /// The next request, answered `+` before no-ack mode.
    fn request(&mut self) -> Vec<u8> {
        let body = self.packet().expect("a request");
        if !self.no_ack {
            self.raw(b"+");
        }
        body
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("the stub writes");
    }

    /// Sends a packet, not waiting for its `+`.
    fn send(&mut self, body: &[u8]) {
        let mut packet = Vec::new();
        write_packet(&mut packet, body);
        self.raw(&packet);
    }

    /// Sends a reply and, before no-ack mode, waits for its `+`.
    fn reply(&mut self, body: &[u8]) {
        self.send(body);
        if !self.no_ack {
            assert_eq!(self.frame(), Some(Frame::Ack), "the client acknowledges");
        }
    }

    /// Sends console output.
    fn output(&mut self, text: &[u8]) {
        let mut body = Vec::new();
        StopReply::Output(text.to_vec()).write(&mut body);
        self.reply(&body);
    }

    /// Serves the handshake: `features` to `qSupported`, no-ack mode if
    /// they offer it and the client asks, `S05` to `?`.
    fn handshake(&mut self, features: &[u8]) {
        let body = self.request();
        assert!(matches!(Request::parse(&body), Ok(Request::Supported(_))));
        self.reply(features);
        let mut body = self.request();
        if Request::parse(&body) == Ok(Request::StartNoAckMode) {
            self.no_ack = true;
            self.send(b"OK");
            body = self.request();
        }
        assert_eq!(Request::parse(&body), Ok(Request::HaltReason));
        self.reply(b"S05");
    }
}

/// The client's end of a socket pair whose other end runs `script` on a
/// thread, and the thread.
fn serve(script: impl FnOnce(&mut Stub) + Send + 'static) -> (UnixStream, thread::JoinHandle<()>) {
    let (client, server) = UnixStream::pair().expect("a socket pair");
    server
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a read timeout");
    let handle = thread::spawn(move || {
        script(&mut Stub {
            stream: server,
            decoder: Decoder::new(),
            frames: VecDeque::new(),
            no_ack: false,
        });
    });
    (client, handle)
}

fn continue_all() -> Request<'static> {
    Request::Resume(vec![ThreadAction {
        action: Action::Continue,
        thread: None,
    }])
}

fn swbreak() -> Feature<'static> {
    Feature {
        name: "swbreak",
        support: Support::Yes,
    }
}

#[test]
fn the_handshake_goes_to_no_ack_mode_when_offered() -> Result<(), Error> {
    let (client, stub) = serve(|stub| {
        let body = stub.request();
        let Ok(Request::Supported(features)) = Request::parse(&body) else {
            panic!("expected qSupported, got {body:?}");
        };
        assert_eq!(features, [swbreak()]);
        stub.reply(b"PacketSize=4000;QStartNoAckMode+;qXfer:features:read+");
        assert_eq!(Request::parse(&stub.request()), Ok(Request::StartNoAckMode));
        stub.no_ack = true;
        stub.send(b"OK");
        // `OK` came in acknowledgement mode; nothing after it is answered.
        assert_eq!(stub.frame(), Some(Frame::Ack));
        assert_eq!(stub.frame(), Some(Frame::Packet(b"?".to_vec())));
        stub.send(b"T05thread:01;");
        assert_eq!(stub.frame(), Some(Frame::Packet(b"g".to_vec())));
        stub.send(b"0011");
        assert_eq!(stub.frame(), None);
    });
    let mut connection = Connection::new(client, usize::MAX);
    let handshake = connection.handshake(&[swbreak()], LONG)?;
    assert!(handshake.no_ack());
    assert!(handshake.supports("qXfer:features:read"));
    assert_eq!(handshake.value("PacketSize"), Some("4000"));
    assert_eq!(handshake.features().iter().count(), 3);
    assert_eq!(handshake.stop(), b"T05thread:01;");
    assert_eq!(connection.limit(), 0x4000);
    assert_eq!(connection.request(&Request::ReadRegisters, LONG)?, b"0011");
    drop(connection);
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn the_handshake_keeps_acknowledging_without_no_ack_mode() -> Result<(), Error> {
    // QEMU's user mode offers no `QStartNoAckMode`.
    let (client, stub) = serve(|stub| {
        stub.handshake(b"PacketSize=1000;qXfer:features:read+");
        assert!(!stub.no_ack);
        assert_eq!(Request::parse(&stub.request()), Ok(Request::ReadRegisters));
        stub.reply(b"0011");
        assert_eq!(stub.frame(), None);
    });
    let mut connection = Connection::new(client, usize::MAX);
    let handshake = connection.handshake(&[swbreak()], LONG)?;
    assert!(!handshake.no_ack());
    assert!(!handshake.supports("QStartNoAckMode"));
    assert_eq!(handshake.stop(), b"S05");
    assert_eq!(connection.limit(), 0x1000);
    assert_eq!(connection.request(&Request::ReadRegisters, LONG)?, b"0011");
    drop(connection);
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn console_output_before_a_reply_is_collected() -> Result<(), Error> {
    let (client, stub) = serve(|stub| {
        assert_eq!(
            Request::parse(&stub.request()),
            Ok(Request::Monitor(b"help".to_vec()))
        );
        stub.output(b"hi\n");
        stub.output(b"there\n");
        stub.reply(b"OK");
    });
    let mut connection = Connection::new(client, usize::MAX);
    let reply = connection.request(&Request::Monitor(b"help".to_vec()), LONG)?;
    assert_eq!(reply, b"OK");
    assert_eq!(
        connection.take_output(),
        Output {
            data: b"hi\nthere\n".to_vec(),
            dropped: 0
        }
    );
    assert_eq!(connection.take_output(), Output::default());
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn a_damaged_reply_is_answered_nack_and_read_again() -> Result<(), Error> {
    let (client, stub) = serve(|stub| {
        stub.request();
        stub.raw(b"$01020304#00");
        assert_eq!(stub.frame(), Some(Frame::Nack));
        stub.reply(b"01020304");
        // Damaged every time: answered `-` three times, then given up.
        stub.request();
        for _ in 0..3 {
            stub.raw(b"$01020304#00");
            assert_eq!(stub.frame(), Some(Frame::Nack));
        }
        stub.raw(b"$01020304#00");
        assert_eq!(stub.frame(), None);
    });
    let mut connection = Connection::new(client, usize::MAX);
    let read = Request::ReadMemory {
        address: 0x1000,
        length: 4,
    };
    assert_eq!(connection.request(&read, LONG)?, b"01020304");
    assert!(matches!(
        connection.request(&read, LONG),
        Err(Error::Protocol(_))
    ));
    drop(connection);
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn a_nack_from_the_stub_sends_the_request_again() -> Result<(), Error> {
    let (client, stub) = serve(|stub| {
        let first = stub.packet().expect("a request");
        stub.raw(b"-");
        assert_eq!(stub.packet(), Some(first));
        stub.raw(b"+");
        stub.reply(b"OK");
        // Refused every time: sent four times, then given up.
        for _ in 0..4 {
            stub.packet().expect("the request again");
            stub.raw(b"-");
        }
        assert_eq!(stub.frame(), None);
    });
    let mut connection = Connection::new(client, usize::MAX);
    assert_eq!(connection.request(&Request::Kill, LONG)?, b"OK");
    assert!(matches!(
        connection.request(&Request::Kill, LONG),
        Err(Error::Protocol(_))
    ));
    drop(connection);
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn noise_between_packets_is_ignored() -> Result<(), Error> {
    let (client, stub) = serve(|stub| {
        stub.request();
        stub.raw(b"\r\nGarbage\x00\xff\n");
        stub.reply(b"OK");
        stub.raw(b"more noise#\r\n");
        stub.request();
        stub.raw(b"\x7f\x80");
        stub.reply(b"E01");
    });
    let mut connection = Connection::new(client, usize::MAX);
    assert_eq!(connection.request(&Request::Kill, LONG)?, b"OK");
    assert_eq!(connection.request(&Request::Kill, LONG)?, b"E01");
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn a_packet_past_the_limit_is_refused() -> Result<(), Error> {
    let (client, stub) = serve(|stub| {
        stub.handshake(b"PacketSize=40");
        // Long as sent, and long once its runs expand (`*~` repeats 97
        // times).
        stub.request();
        stub.reply(&[b'a'; 1000]);
        stub.request();
        stub.reply(b"0*~*~*~");
        stub.request();
        stub.reply(b"OK");
    });
    let mut connection = Connection::new(client, usize::MAX);
    connection.handshake(&[], LONG)?;
    assert_eq!(connection.limit(), 0x40);
    for _ in 0..2 {
        assert!(matches!(
            connection.request(&Request::ReadRegisters, LONG),
            Err(Error::Protocol(_))
        ));
    }
    assert_eq!(connection.request(&Request::Kill, LONG)?, b"OK");
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn a_resume_waits_for_its_stop() -> Result<(), Error> {
    let (go, wait) = mpsc::channel();
    let (client, stub) = serve(move |stub| {
        stub.handshake(b"QStartNoAckMode+");
        assert_eq!(Request::parse(&stub.request()), Ok(continue_all()));
        wait.recv().expect("the go-ahead");
        stub.output(b"out\n");
        stub.reply(b"T05thread:01;");
    });
    let mut connection = Connection::new(client, usize::MAX);
    assert!(connection.handshake(&[], LONG)?.no_ack());
    connection.resume(&continue_all())?;
    assert!(connection.is_running());
    assert_eq!(connection.wait_stop(SHORT)?, None);
    assert!(connection.is_running());
    go.send(()).expect("the stub waits");
    assert_eq!(connection.wait_stop(LONG)?, Some(b"T05thread:01;".to_vec()));
    assert!(!connection.is_running());
    assert_eq!(connection.take_output().data, b"out\n");
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn an_interrupt_from_another_thread_ends_a_wait() -> Result<(), Error> {
    let (client, stub) = serve(|stub| {
        assert_eq!(Request::parse(&stub.request()), Ok(Request::Continue(None)));
        assert_eq!(stub.frame(), Some(Frame::Interrupt));
        stub.reply(b"T02thread:01;");
    });
    let mut connection = Connection::new(client, usize::MAX);
    connection.resume(&Request::Continue(None))?;
    let interrupter = connection.interrupter()?;
    let interrupting = thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        interrupter.interrupt()
    });
    assert_eq!(connection.wait_stop(LONG)?, Some(b"T02thread:01;".to_vec()));
    interrupting.join().expect("the interrupting thread")?;
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn requests_are_refused_while_the_program_runs() -> Result<(), Error> {
    let (client, stub) = serve(|stub| {
        assert_eq!(Request::parse(&stub.request()), Ok(Request::Step(None)));
        // Nothing but the interrupt reaches the stub while it runs.
        assert_eq!(stub.frame(), Some(Frame::Interrupt));
        stub.reply(b"S05");
        assert_eq!(Request::parse(&stub.request()), Ok(Request::ReadRegisters));
        stub.reply(b"00");
    });
    let mut connection = Connection::new(client, usize::MAX);
    let invalid = |result: Result<_, Error>| matches!(result, Err(Error::Misuse(_)));
    assert!(invalid(connection.wait_stop(SHORT).map(drop)));
    assert!(invalid(connection.resume(&Request::ReadRegisters)));
    connection.resume(&Request::Step(None))?;
    assert!(matches!(
        connection.request(&Request::ReadRegisters, LONG),
        Err(Error::Running)
    ));
    assert!(matches!(
        connection.resume(&Request::Continue(None)),
        Err(Error::Running)
    ));
    assert!(matches!(
        connection.read_xfer("features", "target.xml", 1 << 20, LONG),
        Err(Error::Running)
    ));
    connection.interrupter()?.interrupt()?;
    assert_eq!(connection.wait_stop(LONG)?, Some(b"S05".to_vec()));
    assert_eq!(connection.request(&Request::ReadRegisters, LONG)?, b"00");
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn qxfer_reads_in_windows_up_to_a_total_limit() -> Result<(), Error> {
    // Every byte, and many that binary data escapes.
    let document: Vec<u8> = (0..=u8::MAX).chain(b"$#}*".repeat(10)).collect();
    let served = document.clone();
    let (client, stub) = serve(move |stub| {
        let mut windows = 0;
        while let Some(body) = stub.packet() {
            stub.raw(b"+");
            let Ok(Request::XferRead(XferRead {
                object,
                annex,
                offset,
                length,
            })) = Request::parse(&body)
            else {
                panic!("expected qXfer, got {body:?}");
            };
            assert_eq!(length, 31, "the limit less the reply's `m` or `l`");
            if (object, annex) != ("features", "target.xml") {
                stub.reply(b"");
                continue;
            }
            windows += 1;
            let mut reply = Vec::new();
            XferChunk::window(&served, offset, length).write(&mut reply);
            stub.reply(&reply);
        }
        assert!(windows >= 10, "{windows} windows");
    });
    let mut connection = Connection::new(client, 32);
    assert_eq!(
        connection.read_xfer("features", "target.xml", 4096, LONG)?,
        document
    );
    assert!(matches!(
        connection.read_xfer("features", "target.xml", 100, LONG),
        Err(Error::Protocol(_))
    ));
    // The stub does not have it: the empty reply.
    assert!(matches!(
        connection.read_xfer("libraries", "", 4096, LONG),
        Err(Error::Protocol(_))
    ));
    drop(connection);
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn a_late_reply_is_dropped_after_a_timeout() -> Result<(), Error> {
    let (go, wait) = mpsc::channel();
    let (client, stub) = serve(move |stub| {
        stub.handshake(b"QStartNoAckMode+");
        stub.request();
        wait.recv().expect("the go-ahead");
        stub.reply(b"AA");
        stub.request();
        stub.reply(b"BB");
    });
    let mut connection = Connection::new(client, usize::MAX);
    connection.handshake(&[], LONG)?;
    let read = |address| Request::ReadMemory { address, length: 1 };
    assert!(matches!(
        connection.request(&read(0), SHORT),
        Err(Error::Timeout)
    ));
    go.send(()).expect("the stub waits");
    assert_eq!(connection.request(&read(1), LONG)?, b"BB");
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn a_stub_hanging_up_mid_wait_is_lost() -> Result<(), Error> {
    let (client, stub) = serve(|stub| {
        assert_eq!(Request::parse(&stub.request()), Ok(Request::Continue(None)));
    });
    let mut connection = Connection::new(client, usize::MAX);
    connection.resume(&Request::Continue(None))?;
    assert!(matches!(connection.wait_stop(LONG), Err(Error::Lost)));
    stub.join().expect("the stub's script");
    Ok(())
}

#[test]
fn a_signal_goes_with_c_and_s_where_vcont_lacks_them() -> Result<(), Error> {
    const DESCRIPTION: &[u8] = b"<target><architecture>i386:x86-64</architecture>\
        <feature name=\"core\"><reg name=\"rip\" bitsize=\"64\"/></feature></target>";
    let thread = ThreadId {
        process: NonZeroU64::new(1).map(Id::Is),
        thread: NonZeroU64::new(1).map_or(Id::Any, Id::Is),
    };
    let (client, stub) = serve(move |stub| {
        stub.handshake(b"QStartNoAckMode+;qXfer:features:read+");
        assert_eq!(
            Request::parse(&stub.request()),
            Ok(Request::SupportedActions)
        );
        // `c` and `s`, not `C` and `S`.
        stub.reply(b"vCont;c;s");
        let body = stub.request();
        let Ok(Request::XferRead(read)) = Request::parse(&body) else {
            panic!("expected qXfer, got {body:?}");
        };
        assert_eq!((read.object, read.annex), ("features", "target.xml"));
        let mut reply = Vec::new();
        XferChunk::window(DESCRIPTION, read.offset, read.length).write(&mut reply);
        stub.reply(&reply);
        let registers = |stub: &mut Stub| {
            assert_eq!(Request::parse(&stub.request()), Ok(Request::ReadRegisters));
            stub.reply(b"0010000000000000");
        };
        registers(stub);
        assert_eq!(Request::parse(&stub.request()), Ok(continue_all()));
        stub.reply(b"T0bthread:p1.1;");
        registers(stub);
        // The signal to the thread that stopped (the stub's current one),
        // every thread resumed.
        assert_eq!(
            Request::parse(&stub.request()),
            Ok(Request::SetThread {
                op: ThreadOp::Resume,
                thread: ThreadId {
                    process: None,
                    thread: Id::All
                }
            })
        );
        stub.reply(b"OK");
        assert_eq!(
            Request::parse(&stub.request()),
            Ok(Request::ContinueSignal {
                signal: 0x0b,
                address: None
            })
        );
        stub.reply(b"T0bthread:p1.1;");
        registers(stub);
        // A step resumes the stepping thread alone.
        assert_eq!(
            Request::parse(&stub.request()),
            Ok(Request::SetThread {
                op: ThreadOp::Resume,
                thread,
            })
        );
        stub.reply(b"OK");
        assert_eq!(
            Request::parse(&stub.request()),
            Ok(Request::StepSignal {
                signal: 0x0b,
                address: None
            })
        );
        stub.reply(b"W00");
    });
    let options = Options {
        static_entry: None,
        timeout: LONG,
    };
    let mut target = Target::connect(File::from(OwnedFd::from(client)), Some("p".into()), options)?;
    target.cont()?;
    let stop = target.wait(LONG)?.expect("a stop");
    assert_eq!(stop.thread, Some(thread));
    assert!(matches!(
        stop.kind,
        StopKind::Signal {
            signal: Signal::SEGV,
            ..
        }
    ));
    target.cont()?;
    target.wait(LONG)?.expect("a stop");
    assert_eq!(target.pending_signal(), Some(Signal::SEGV));
    target.step(thread)?;
    let end = target.wait(LONG)?.expect("the end");
    assert_eq!(end.kind, StopKind::Exited { code: 0 });
    drop(target);
    stub.join().expect("the stub's script");
    Ok(())
}
