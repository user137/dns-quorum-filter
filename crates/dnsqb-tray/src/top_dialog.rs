//! T-301: a dialog a worker thread shows after its work (a `certutil` result,
//! the removal report) used to open behind other windows — Windows gives the
//! foreground only to the thread the user last clicked, and the worker's
//! dialog has no owner. [`show`] hands the dialog to the event loop, which
//! gives it the same hidden always-on-top owner as the automatic offers
//! (T-269, [`crate::topmost_owner`]) and shows it on a throwaway thread; the
//! worker waits for the answer as before.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};

/// One dialog waiting for the event loop, and where its answer goes.
pub(crate) struct Request {
    dialog: rfd::MessageDialog,
    reply: mpsc::Sender<rfd::MessageDialogResult>,
}

static QUEUE: parking_lot::Mutex<VecDeque<Request>> = parking_lot::Mutex::new(VecDeque::new());

/// Shows `dialog` above other windows and returns the answer. Called from a
/// worker thread, never the event loop's own: it blocks until the dialog
/// closes. Once the event loop is gone (the app is exiting) the dialog is
/// shown here, without an owner, as before T-301.
pub(crate) fn show(dialog: rfd::MessageDialog) -> rfd::MessageDialogResult {
    let (reply, answer) = mpsc::channel();
    for request in enqueue(Request { dialog, reply }, crate::try_wake_event_loop) {
        show_now(request);
    }
    // A dropped sender means the showing thread died; nothing was answered.
    answer.recv().unwrap_or(rfd::MessageDialogResult::Cancel)
}

/// Queues `request` and wakes the loop; when the loop can't be woken, every
/// queued request comes back to be shown by the caller — nobody else will.
fn enqueue(request: Request, wake: impl FnOnce() -> bool) -> Vec<Request> {
    QUEUE.lock().push_back(request);
    if wake() {
        Vec::new()
    } else {
        QUEUE.lock().drain(..).collect()
    }
}

fn show_now(request: Request) {
    // The worker waiting on the other end may be gone; nothing to tell it.
    let _ = request.reply.send(request.dialog.show());
}

/// Hidden owners of the dialogs the event loop opened, each kept alive until
/// its dialog closes.
#[derive(Default)]
pub(crate) struct Owners(Vec<(tao::window::Window, Arc<AtomicBool>)>);

/// Event-loop side of [`show`]: drops the owners of closed dialogs, then opens
/// every queued one above other windows.
pub(crate) fn drain(owners: &mut Owners, target: &tao::event_loop::EventLoopWindowTarget<()>) {
    owners
        .0
        .retain(|(_, closed)| !closed.load(Ordering::SeqCst));
    let queued: Vec<Request> = QUEUE.lock().drain(..).collect();
    for mut request in queued {
        let closed = Arc::new(AtomicBool::new(false));
        if let Some(owner) = crate::topmost_owner(target) {
            request.dialog = request.dialog.set_parent(&owner);
            owners.0.push((owner, Arc::clone(&closed)));
        }
        std::thread::spawn(move || {
            show_now(request);
            closed.store(true, Ordering::SeqCst);
            crate::wake_event_loop();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> (Request, mpsc::Receiver<rfd::MessageDialogResult>) {
        let (reply, answer) = mpsc::channel();
        (
            Request {
                dialog: rfd::MessageDialog::new(),
                reply,
            },
            answer,
        )
    }

    // One test: both cases share the static queue.
    #[test]
    fn a_running_loop_takes_the_dialog_and_a_gone_one_gives_it_back() {
        let (first, _first_answer) = request();
        assert!(enqueue(first, || true).is_empty(), "the loop shows it");
        assert_eq!(QUEUE.lock().len(), 1);
        let (second, _second_answer) = request();
        let back = enqueue(second, || false);
        assert_eq!(
            back.len(),
            2,
            "nobody drains the queue, the caller shows both"
        );
        assert!(QUEUE.lock().is_empty());
    }
}
