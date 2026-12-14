//! Live owner-path device sockets an embedder can close without unpairing.
use crate::operator_hooks::LiveSocketClose;
use std::collections::HashMap;
use tokio::sync::watch;

#[derive(Default)]
pub(super) struct LiveSockets {
    next: u64,
    sessions: HashMap<String, (u64, watch::Sender<Option<LiveSocketClose>>)>,
}

impl LiveSockets {
    /// Replaces any previous registration for `device_id`. Dropping the old
    /// sender wakes that session so it leaves the loop.
    pub(super) fn track(
        &mut self,
        device_id: &str,
    ) -> (u64, watch::Receiver<Option<LiveSocketClose>>) {
        self.next = self.next.saturating_add(1);
        let generation = self.next;
        let (tx, rx) = watch::channel(None);
        self.sessions.insert(device_id.to_owned(), (generation, tx));
        (generation, rx)
    }

    pub(super) fn untrack(&mut self, device_id: &str, generation: u64) {
        if self
            .sessions
            .get(device_id)
            .is_some_and(|(current, _)| *current == generation)
        {
            self.sessions.remove(device_id);
        }
    }

    pub(super) fn close(&self, device_id: &str, reason: LiveSocketClose) -> bool {
        self.sessions
            .get(device_id)
            .is_some_and(|(_, tx)| tx.send(Some(reason)).is_ok())
    }
}
