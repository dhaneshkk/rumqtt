use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

use super::{
    scheduler::{PauseReason, Tracker},
    ConnectionEvents,
};

pub struct Graveyard {
    connections: HashMap<String, SavedState>,
}

impl Graveyard {
    pub fn new() -> Graveyard {
        Graveyard {
            connections: HashMap::new(),
        }
    }

    /// Take the saved state of `id`. A session whose expiry has passed is dropped here
    /// (only its metrics are returned), as if it had been discarded on time.
    pub fn retrieve(&mut self, id: &str) -> Option<SavedState> {
        let mut saved = self.connections.remove(id)?;
        if saved.is_expired(Instant::now()) {
            saved.session_state = None;
            saved.expires_at = None;
        }
        Some(saved)
    }

    /// Discard every session whose Session Expiry Interval has elapsed (metrics are kept,
    /// like a clean session's). Returns the client ids whose session ended.
    pub fn sweep(&mut self, now: Instant) -> Vec<String> {
        let mut ended = Vec::new();
        for (id, saved) in self.connections.iter_mut() {
            if saved.is_expired(now) {
                saved.session_state = None;
                saved.expires_at = None;
                ended.push(id.clone());
            }
        }
        ended
    }

    /// Save connection tracker
    pub fn save_state(
        &mut self,
        mut tracker: Tracker,
        subscriptions: HashSet<String>,
        metrics: ConnectionEvents,
        unacked_pubrels: VecDeque<u16>,
        expires_at: Option<Instant>,
    ) {
        tracker.pause(PauseReason::Busy);
        let id = tracker.id.clone();

        let session_state = SessionState {
            tracker,
            subscriptions,
            unacked_pubrels,
        };

        self.connections.insert(
            id,
            SavedState {
                session_state: Some(session_state),
                metrics,
                expires_at,
            },
        );
    }

    /// Save only metrics for connection
    pub fn save_metrics(&mut self, id: String, metrics: ConnectionEvents) {
        self.connections.insert(
            id,
            SavedState {
                session_state: None,
                metrics,
                expires_at: None,
            },
        );
    }
}

#[derive(Debug)]
pub struct SavedState {
    pub session_state: Option<SessionState>,
    pub metrics: ConnectionEvents,
    /// When the kept session expires; `None` = never (or no session kept)
    pub expires_at: Option<Instant>,
}

impl SavedState {
    fn is_expired(&self, now: Instant) -> bool {
        self.session_state.is_some() && self.expires_at.is_some_and(|t| now >= t)
    }
}

#[derive(Debug)]
pub struct SessionState {
    pub tracker: Tracker,
    pub subscriptions: HashSet<String>,
    // used for pubrel in qos2
    pub unacked_pubrels: VecDeque<u16>,
}
