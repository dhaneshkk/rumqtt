//! Releases application (manual) acknowledgements in the order the PUBLISH packets arrived.
//!
//! MQTT 3.1.1 §4.6 and MQTT 5.0 §4.6 ([MQTT-4.6.0-2], [MQTT-4.6.0-3]) require a client to send
//! PUBACK (QoS 1) and PUBREC (QoS 2) packets in the order the corresponding PUBLISH packets were
//! received. With manual acks the application may acknowledge in any order, so an early ack is
//! held until every earlier publication of the same QoS has been acknowledged.
//!
//! The model of `release` and its ordering guarantee is proved in `rumqttc/lean/AckOrder.lean`.

use std::collections::{HashMap, VecDeque};

#[derive(Debug, Clone)]
pub(crate) struct AckOrder<T> {
    /// Packet ids awaiting an application ack, in arrival order.
    order: VecDeque<u16>,
    /// Acks given by the application but not yet releasable.
    ready: HashMap<u16, T>,
}

impl<T> Default for AckOrder<T> {
    fn default() -> Self {
        Self {
            order: VecDeque::new(),
            ready: HashMap::new(),
        }
    }
}

impl<T> AckOrder<T> {
    /// Record an incoming PUBLISH that the application will acknowledge. A retransmission
    /// (DUP) of a packet id that is already pending keeps its original position.
    pub(crate) fn expect(&mut self, pkid: u16) {
        if !self.order.contains(&pkid) {
            self.order.push_back(pkid);
        }
    }

    /// The application acknowledged `pkid`. Returns the acks that may now be sent, in arrival
    /// order. An ack for a packet id that is not pending is passed through unchanged.
    pub(crate) fn release(&mut self, pkid: u16, ack: T) -> Vec<T> {
        if !self.order.contains(&pkid) {
            return vec![ack];
        }
        self.ready.insert(pkid, ack);
        let mut out = Vec::new();
        while let Some(front) = self.order.front() {
            match self.ready.remove(front) {
                Some(ack) => {
                    out.push(ack);
                    self.order.pop_front();
                }
                None => break,
            }
        }
        out
    }

    /// Forget everything (connection lost: the server retransmits unacknowledged PUBLISHes).
    pub(crate) fn clear(&mut self) {
        self.order.clear();
        self.ready.clear();
    }

    #[cfg(test)]
    pub(crate) fn pending(&self) -> usize {
        self.order.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_acks_pass_straight_through() {
        let mut a = AckOrder::default();
        for p in 1..=3 {
            a.expect(p);
        }
        assert_eq!(a.release(1, 1), vec![1]);
        assert_eq!(a.release(2, 2), vec![2]);
        assert_eq!(a.release(3, 3), vec![3]);
        assert_eq!(a.pending(), 0);
    }

    #[test]
    fn early_acks_wait_for_earlier_ones() {
        let mut a = AckOrder::default();
        for p in [5, 6, 7, 8] {
            a.expect(p);
        }
        assert!(a.release(8, 8).is_empty());
        assert!(a.release(6, 6).is_empty());
        assert_eq!(a.release(5, 5), vec![5, 6]);
        assert_eq!(a.release(7, 7), vec![7, 8]);
        assert_eq!(a.pending(), 0);
    }

    #[test]
    fn duplicates_keep_position_and_unknown_pass_through() {
        let mut a = AckOrder::default();
        a.expect(1);
        a.expect(2);
        a.expect(1); // DUP redelivery
        assert!(a.release(2, 2).is_empty());
        assert_eq!(a.release(1, 1), vec![1, 2]);
        assert_eq!(a.release(9, 9), vec![9]);
    }

    #[test]
    fn exhaustive_small_permutations_preserve_arrival_order() {
        // Every ack order of 6 packets releases exactly the arrival order.
        let ids = [11u16, 3, 7, 1, 9, 4];
        let mut perm: Vec<usize> = (0..ids.len()).collect();
        let mut count = 0;
        loop {
            let mut a = AckOrder::default();
            ids.iter().for_each(|p| a.expect(*p));
            let mut sent = Vec::new();
            for i in &perm {
                sent.extend(a.release(ids[*i], ids[*i]));
            }
            assert_eq!(sent, ids.to_vec(), "ack order {perm:?}");
            count += 1;
            // next permutation
            let k = match (0..perm.len() - 1).rev().find(|&k| perm[k] < perm[k + 1]) {
                Some(k) => k,
                None => break,
            };
            let l = (k + 1..perm.len())
                .rev()
                .find(|&l| perm[k] < perm[l])
                .unwrap();
            perm.swap(k, l);
            perm[k + 1..].reverse();
        }
        assert_eq!(count, 720);
    }
}
