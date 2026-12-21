//! Connection receive credit. Advertised credit cannot be recalled from an idle
//! peer, so account for each increase until the entire connection is gone.
pub(crate) const RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;

#[cfg(feature = "server")]
pub(crate) use server::*;

#[cfg(feature = "server")]
mod server {
    use super::RECEIVE_WINDOW;
    use tokio::sync::{Notify, Semaphore, SemaphorePermit};

    pub(crate) const CONNECTIONS: usize = 128;
    const MIB: u32 = 1024 * 1024;
    pub(crate) const INITIAL: u32 = MIB / 2;
    // All carriers have a floor, including the last one. Progressively scarcer
    // boosts leave room for other authenticated carriers on a long-RTT link.
    // Each tier is (slots, target connection window), NOT incremental bytes.
    const TIERS: [(usize, u32); 3] = [
        (16, INITIAL + MIB),
        (4, INITIAL + 6 * MIB),
        (1, RECEIVE_WINDOW),
    ];

    pub(crate) struct ReceiveBudget([Semaphore; TIERS.len()]);
    impl ReceiveBudget {
        pub(crate) fn new() -> Self {
            Self(TIERS.map(|(slots, _)| Semaphore::new(slots)))
        }

        /// One pinned waiter per connection. Never block accept or DATA on a
        /// boost. Retain the earlier permits while queued for the next tier.
        pub(crate) async fn upgrade(
            &self,
            tier: usize,
            authorized: &Notify,
        ) -> (SemaphorePermit<'_>, u32) {
            if tier == 0 {
                authorized.notified().await;
            }
            let Some(pool) = self.0.get(tier) else {
                return std::future::pending().await;
            };
            (
                pool.acquire()
                    .await
                    .expect("private semaphore never closed"),
                TIERS[tier].1,
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::future::{Future, poll_fn};
        use std::task::Poll;

        #[tokio::test]
        async fn fifth_connection_has_room_for_more_than_one_base_window() {
            let budget = ReceiveBudget::new();
            let mut held = Vec::new();
            let mut windows = [INITIAL; CONNECTIONS];
            for window in &mut windows {
                let auth = Notify::new();
                auth.notify_one();
                for tier in 0..TIERS.len() {
                    let mut next = std::pin::pin!(budget.upgrade(tier, &auth));
                    let Poll::Ready((permit, size)) =
                        poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx))).await
                    else {
                        break;
                    };
                    held.push(permit);
                    *window = size;
                }
            }
            assert_eq!(windows[0], RECEIVE_WINDOW);
            assert!(windows[4] >= MIB);
            assert!(windows.iter().all(|w| *w >= 512 * 1024));
            assert!(windows.iter().sum::<u32>() <= 128 * MIB);
            assert!(budget.0.iter().all(|pool| pool.available_permits() == 0));
            drop(held);
            for (pool, (slots, _)) in budget.0.iter().zip(TIERS) {
                assert_eq!(pool.available_permits(), slots);
            }
        }

        #[tokio::test]
        async fn waits_for_authorization_then_promotes_existing_waiter_on_release() {
            let budget = ReceiveBudget::new();
            let auth = Notify::new();
            let mut next = std::pin::pin!(budget.upgrade(0, &auth));
            poll_fn(|cx| {
                assert!(next.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            let held = budget.0[0].try_acquire_many(TIERS[0].0 as u32).unwrap();
            auth.notify_one();
            poll_fn(|cx| {
                assert!(next.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(held);
            assert_eq!(next.await.1, TIERS[0].1);
        }
    }
}
