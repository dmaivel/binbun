//! Worker threads that run tasks, the earliest first, for as long as a
//! whole-program pass needs them ([`Pool`]): the passes queue a task once
//! what it reads is found, so no thread waits on a stage of others it
//! does not read.

use std::any::Any;
use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc::{Receiver, Sender, TryRecvError};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

/// A task of a [`Pool`]: it may queue more on the pool it runs on.
pub(crate) type Task<'s> = Box<dyn FnOnce(&Pool<'s>) + Send + 's>;

/// Worker threads taking tasks from one queue, the earliest (by the
/// place each is queued at) first; tasks borrow what outlives `'s`. A
/// task that panics stops the pool: the tasks queued are dropped, those
/// queued later never run, [`Pool::receive`] returns `None` and the
/// panic goes on from [`Pool::scope`].
pub(crate) struct Pool<'s> {
    state: Mutex<State<'s>>,
    /// Signalled when a task is queued or the pool stops.
    work: Condvar,
    /// Signalled when a task posts ([`Pool::post`]) or the pool stops.
    news: Condvar,
}

/// A [`Pool`]'s queue, by place and then by when queued, and whether it
/// stopped (closed, or a task panicked: with what it panicked with).
struct State<'s> {
    queue: BTreeMap<(usize, u64), Task<'s>>,
    queued: u64,
    closed: bool,
    panic: Option<Box<dyn Any + Send>>,
}

impl<'s> Pool<'s> {
    /// `run` with a pool of `threads` workers (at least one), which stop
    /// when it returns.
    pub(crate) fn scope<R>(threads: usize, run: impl FnOnce(&Self) -> R) -> R {
        let pool = Self {
            state: Mutex::new(State {
                queue: BTreeMap::new(),
                queued: 0,
                closed: false,
                panic: None,
            }),
            work: Condvar::new(),
            news: Condvar::new(),
        };
        let result = thread::scope(|scope| {
            for _ in 0..threads.max(1) {
                scope.spawn(|| pool.work());
            }
            let _closing = Closing(&pool);
            run(&pool)
        });
        if let Some(payload) = pool.lock().panic.take() {
            panic::resume_unwind(payload);
        }
        result
    }

    /// Its state, whatever thread panicked holding it.
    fn lock(&self) -> MutexGuard<'_, State<'s>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues `task` at `place`: it runs before every task queued at a
    /// later place, and after those queued earlier at the same one.
    pub(crate) fn spawn(&self, place: usize, task: impl FnOnce(&Self) + Send + 's) {
        let mut state = self.lock();
        if state.closed {
            return;
        }
        state.queued += 1;
        let key = (place, state.queued);
        state.queue.insert(key, Box::new(task));
        drop(state);
        self.work.notify_one();
    }

    /// `message` to `to`, and a wake for whoever waits on the pool's news
    /// ([`Self::receive`]).
    pub(crate) fn post<M>(&self, to: &Sender<M>, message: M) {
        // A receiver gone stopped waiting: nothing to tell.
        let _ = to.send(message);
        let _state = self.lock();
        self.news.notify_all();
    }

    /// The next message posted to `from` ([`Self::post`]), once there is
    /// one; `None` once the pool stopped or no sender is left.
    pub(crate) fn receive<M>(&self, from: &Receiver<M>) -> Option<M> {
        let mut state = self.lock();
        loop {
            match from.try_recv() {
                Ok(message) => return Some(message),
                Err(TryRecvError::Disconnected) => return None,
                Err(TryRecvError::Empty) => {}
            }
            if state.closed {
                return None;
            }
            state = self
                .news
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// A worker: runs the earliest task until the pool stops.
    fn work(&self) {
        loop {
            let task = {
                let mut state = self.lock();
                loop {
                    if state.closed {
                        return;
                    }
                    if let Some((_, task)) = state.queue.pop_first() {
                        break task;
                    }
                    state = self
                        .work
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            };
            if let Err(payload) = panic::catch_unwind(AssertUnwindSafe(|| task(self))) {
                let dropped = {
                    let mut state = self.lock();
                    state.closed = true;
                    state.panic.get_or_insert(payload);
                    core::mem::take(&mut state.queue)
                };
                drop(dropped);
                self.work.notify_all();
                self.news.notify_all();
                return;
            }
        }
    }
}

/// Stops its [`Pool`] when dropped (the pass over, or stopped by a panic
/// on the thread running it): the workers end once their tasks do.
struct Closing<'p, 's>(&'p Pool<'s>);

impl Drop for Closing<'_, '_> {
    fn drop(&mut self) {
        let dropped = {
            let mut state = self.0.lock();
            state.closed = true;
            core::mem::take(&mut state.queue)
        };
        drop(dropped);
        self.0.work.notify_all();
        self.0.news.notify_all();
    }
}
