//! A join that never waits, for a teardown with a deadline (design 25.7).
//!
//! [`JoinHandle::is_finished`] says only that the thread's body has returned.
//! The thread-local destructors run after that, and [`JoinHandle::join`]
//! waits for them too. This asks the kernel's own answer instead.

use std::{os::unix::thread::JoinHandleExt, thread::JoinHandle};

/// Joins the thread of `handle` if it has exited, thread-local destructors
/// included. Otherwise returns the handle unchanged. Never blocks.
pub fn try_join(handle: JoinHandle<()>) -> Result<(), JoinHandle<()>> {
    // SAFETY: `handle` is held by value, so the thread has been neither
    // joined nor detached, and nothing else can do either during this call.
    // A null return-value pointer is allowed.
    let result = unsafe { libc::pthread_tryjoin_np(handle.as_pthread_t(), core::ptr::null_mut()) };
    if result != 0 {
        // `EBUSY`: still running. Any other error joined nothing either.
        return Err(handle);
    }
    // Joined above: this gives up the handle without detaching the thread
    // again, and the id is not used any further.
    let _ = handle.into_pthread_t();
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use {
        super::*,
        std::{
            cell::RefCell,
            sync::mpsc,
            thread,
            time::{Duration, Instant},
        },
    };

    const DEADLINE: Duration = Duration::from_secs(30);

    /// Holds its thread in the thread-local destructor until released.
    struct Tail {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }

    impl Drop for Tail {
        fn drop(&mut self) {
            let _ = self.entered.send(());
            let _ = self.release.recv_timeout(DEADLINE);
        }
    }

    thread_local! {
        static TAIL: RefCell<Option<Tail>> = const { RefCell::new(None) };
    }

    #[test]
    fn a_thread_in_its_thread_local_destructor_is_not_joined() {
        let (entered, arrived) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let handle = thread::spawn(move || {
            TAIL.with(|tail| {
                *tail.borrow_mut() = Some(Tail {
                    entered,
                    release: released,
                });
            });
        });
        arrived.recv_timeout(DEADLINE).unwrap();
        assert!(handle.is_finished(), "the body has returned");
        let mut handle = try_join(handle).expect_err("the thread has not exited");

        release.send(()).unwrap();
        let deadline = Instant::now().checked_add(DEADLINE).unwrap();
        while let Err(busy) = try_join(handle) {
            assert!(Instant::now() < deadline, "the thread never exited");
            handle = busy;
            thread::sleep(Duration::from_millis(1));
        }
    }
}
