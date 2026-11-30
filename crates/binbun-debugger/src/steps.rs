//! Steps built of breakpoints: over an instruction (a call run whole, to
//! where it returns), out of a function (to the return address its frame
//! gives), and to an address (a run-to). Each is a temporary breakpoint of
//! ours and the stack pointer its hit must have: a hit below it is a
//! deeper call of the same code (a recursion) and is passed.
//!
//! Each comes two ways: whole ([`Target::run_to`], [`Target::step_over`],
//! [`Target::step_out`]), waiting up to a deadline and interrupting the
//! program then; or in parts for a caller that serves other requests while
//! the program runs, or judges stops of its own on the way (a breakpoint's
//! condition): `begin_*` resumes, [`Target::wait_run_to`] waits a while,
//! [`Target::end_run_to`] takes the breakpoint out once it has stopped.
//! The step's own hit is a [`StopKind::Step`]; any other stop (another
//! breakpoint, a signal, an interrupt, the end) is returned as it is.

use std::time::{Duration, Instant};

use binbun_disasm::x86::Mode;
use binbun_disasm::{Arch, Flow, decode};
use gdb_remote::thread::ThreadId;

use crate::Error;
use crate::breakpoints::{BreakpointId, BreakpointKind};
use crate::frames::StackOffsets;
use crate::stop::{Stop, StopKind};
use crate::target::Target;

type Result<T, E = Error> = std::result::Result<T, E>;

/// The longest an x86-64 instruction is.
pub const LONGEST_INSTRUCTION: usize = 15;

/// A run to an address under way: its temporary breakpoint, and the stack
/// pointer a hit must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunTo {
    /// The temporary breakpoint.
    pub breakpoint: BreakpointId,
    /// The least stack pointer a hit stops at (none: any).
    pub sp_above: Option<u64>,
}

impl Target {
    /// If the instruction at the pc is a call, the live address of the one
    /// after it (where the call returns to): the pc of the thread that
    /// stopped, or of the one [`Self::with_thread`] reads.
    ///
    /// # Errors
    ///
    /// [`Error::Running`], [`Error::Exited`]; else the connection's.
    pub fn call_return(&mut self) -> Result<Option<u64>> {
        self.stopped()?;
        let Some(pc) = self.read_pc()? else {
            return Ok(None);
        };
        let mut bytes = [0; LONGEST_INSTRUCTION];
        let read = self.read_memory(pc, &mut bytes)?;
        let Ok(instruction) = decode(
            Arch::X86(Mode::Bits64),
            bytes.get(..read).unwrap_or_default(),
            pc,
        ) else {
            return Ok(None);
        };
        Ok(match instruction.flow() {
            Flow::Call(_) => Some(pc.wrapping_add(instruction.len() as u64)),
            Flow::Next
            | Flow::Jump(_)
            | Flow::Branch(_)
            | Flow::Return
            | Flow::Trap { .. }
            | Flow::SystemCall
            | Flow::ExceptionReturn
            | Flow::Halt => None,
        })
    }

    /// Resumes the program to run to the live address `live`, a hit there
    /// stopping only with the stack pointer at `sp_above` or above: a
    /// temporary breakpoint set, then the program continued.
    ///
    /// # Errors
    ///
    /// As [`Self::add_breakpoint`] and [`Self::cont`] (the breakpoint taken
    /// out again if the program could not resume).
    pub fn begin_run_to(&mut self, live: u64, sp_above: Option<u64>) -> Result<RunTo> {
        self.stopped()?;
        let breakpoint = self.add_breakpoint(live, BreakpointKind::Software)?;
        if let Err(error) = self.cont() {
            let _ = self.remove_breakpoint(breakpoint);
            return Err(error);
        }
        Ok(RunTo {
            breakpoint,
            sp_above,
        })
    }

    /// The stop of the run `run`, waited for up to `timeout`: its hit as a
    /// [`StopKind::Step`] (the target's stop too), any other stop as it is;
    /// a hit below its stack pointer passed (the program continued). `None`
    /// if it still runs then.
    ///
    /// # Errors
    ///
    /// As [`Self::wait`]; the stack pointer's read, and the resume past a
    /// deeper hit ([`Self::cont`]).
    pub fn wait_run_to(&mut self, run: &RunTo, timeout: Duration) -> Result<Option<Stop>> {
        let deadline = Instant::now().checked_add(timeout);
        loop {
            let left = deadline.map_or(timeout, |deadline| {
                deadline.saturating_duration_since(Instant::now())
            });
            let Some(stop) = self.wait(left)? else {
                return Ok(None);
            };
            if stop.kind != (StopKind::Breakpoint { id: run.breakpoint }) {
                return Ok(Some(stop));
            }
            let sp = self.register("rsp")?.and_then(|value| value.to_u64());
            let high = match (run.sp_above, sp) {
                (Some(above), Some(sp)) => sp >= above,
                // Without the stack pointer, the hit is taken as it is.
                (None, _) | (_, None) => true,
            };
            if high {
                return Ok(Some(self.restop(StopKind::Step)));
            }
            self.cont()?;
        }
    }

    /// Ends the run `run`: its breakpoint taken out of the stopped program
    /// (nothing to do once it ended, or if it was removed already).
    ///
    /// # Errors
    ///
    /// [`Error::Running`] while the program runs (interrupt it, then end
    /// the run again); else as [`Self::remove_breakpoint`].
    pub fn end_run_to(&mut self, run: &RunTo) -> Result<()> {
        if self.is_running() {
            return Err(Error::Running);
        }
        if self.stop().is_some_and(|stop| stop.kind.is_end()) {
            return Ok(());
        }
        match self.remove_breakpoint(run.breakpoint) {
            Ok(()) | Err(Error::Misuse(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Runs to the live address `live` with the stack pointer at
    /// `sp_above` or above ([`Self::begin_run_to`]): a [`StopKind::Step`]
    /// there, or what stopped the program first; once `timeout` passes,
    /// the program is interrupted and that stop returned. The temporary
    /// breakpoint is gone after.
    ///
    /// # Errors
    ///
    /// As [`Self::begin_run_to`] and [`Self::wait_run_to`];
    /// [`Error::Timeout`] if the program does not stop within the target's
    /// timeout of the interrupt.
    pub fn run_to(&mut self, live: u64, sp_above: Option<u64>, timeout: Duration) -> Result<Stop> {
        let run = self.begin_run_to(live, sp_above)?;
        self.finish_step(Some(run), timeout)
    }

    /// Resumes the program for one instruction of the thread that stopped,
    /// a call run whole: a run to where it returns with the stack pointer
    /// it has now (`Some`), else a step of the instruction (`None`: wait
    /// with [`Self::wait`]).
    ///
    /// # Errors
    ///
    /// [`Error::Misuse`] if the stub did not say which thread stopped; as
    /// [`Self::begin_run_to`] and [`Self::step`].
    pub fn begin_step_over(&mut self) -> Result<Option<RunTo>> {
        let thread = self.stopped()?.thread.ok_or(Error::Misuse(
            "the stub did not say which thread stopped: step one by name",
        ))?;
        self.begin_step_over_of(thread)
    }

    /// Resumes the program for one instruction of `thread`, a call run
    /// whole ([`Self::begin_step_over`]): a run to where it returns with
    /// the stack pointer `thread` has now, every thread running (`Some`),
    /// else a step of `thread`'s instruction (`None`).
    ///
    /// # Errors
    ///
    /// As [`Self::with_thread`], [`Self::begin_run_to`] and [`Self::step`].
    pub fn begin_step_over_of(&mut self, thread: ThreadId) -> Result<Option<RunTo>> {
        let (after, sp) = self.with_thread(thread, |target| {
            let after = target.call_return()?;
            let sp = target.register("rsp")?.and_then(|value| value.to_u64());
            Ok::<_, Error>((after, sp))
        })?;
        match after {
            Some(after) => self.begin_run_to(after, sp).map(Some),
            None => self.step(thread).map(|()| None),
        }
    }

    /// Steps one instruction of the thread that stopped, a call run whole
    /// ([`Self::begin_step_over`]): a [`StopKind::Step`] after it, or what
    /// stopped the program first; once `timeout` passes, the program is
    /// interrupted and that stop returned.
    ///
    /// # Errors
    ///
    /// As [`Self::begin_step_over`] and [`Self::run_to`].
    pub fn step_over(&mut self, timeout: Duration) -> Result<Stop> {
        let run = self.begin_step_over()?;
        self.finish_step(run, timeout)
    }

    /// Resumes the program to run until the current function returns to
    /// its caller: to the return address its frame gives, the stack popped
    /// to its canonical frame address. `offsets`: the analysis's stack
    /// pointer and save slots in the main image, for a function its call
    /// frame information does not unwind ([`Self::frames`]).
    ///
    /// # Errors
    ///
    /// [`Error::Misuse`] if no frame unwinds past this one; as
    /// [`Self::frames`] and [`Self::begin_run_to`].
    pub fn begin_step_out(&mut self, offsets: Option<&dyn StackOffsets>) -> Result<RunTo> {
        let frames = self.frames(None, 2, offsets)?;
        let [frame, caller] = frames.as_slice() else {
            return Err(Error::Misuse(
                "the caller is unknown: no frame unwinds past this one",
            ));
        };
        let (live, cfa) = (caller.pc, frame.cfa);
        self.begin_run_to(live, Some(cfa))
    }

    /// Runs until the current function returns to its caller
    /// ([`Self::begin_step_out`]): a [`StopKind::Step`] there, or what
    /// stopped the program first; once `timeout` passes, the program is
    /// interrupted and that stop returned.
    ///
    /// # Errors
    ///
    /// As [`Self::begin_step_out`] and [`Self::run_to`].
    pub fn step_out(
        &mut self,
        offsets: Option<&dyn StackOffsets>,
        timeout: Duration,
    ) -> Result<Stop> {
        let run = self.begin_step_out(offsets)?;
        self.finish_step(Some(run), timeout)
    }

    /// The stop of a step begun (a run to an address, else a plain step),
    /// the program interrupted once `timeout` passes; the run ended.
    fn finish_step(&mut self, run: Option<RunTo>, timeout: Duration) -> Result<Stop> {
        let stop = self.await_step(run.as_ref(), timeout);
        let ended = match &run {
            Some(run) if !self.is_running() => self.end_run_to(run),
            Some(_) | None => Ok(()),
        };
        let stop = stop?;
        ended?;
        Ok(stop)
    }

    fn await_step(&mut self, run: Option<&RunTo>, timeout: Duration) -> Result<Stop> {
        let waited = match run {
            Some(run) => self.wait_run_to(run, timeout)?,
            None => self.wait(timeout)?,
        };
        if let Some(stop) = waited {
            return Ok(stop);
        }
        self.interrupter()?.interrupt()?;
        let limit = self.timeout();
        let halted = match run {
            Some(run) => self.wait_run_to(run, limit)?,
            None => self.wait(limit)?,
        };
        halted.ok_or(Error::Timeout)
    }
}
