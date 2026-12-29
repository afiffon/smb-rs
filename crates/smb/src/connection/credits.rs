use crate::sync_helpers::*;
use maybe_async::*;
use smb_msg::{Header, Status};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};

/// The credits the server granted this connection (MS-SMB2 3.2.4.1.2).
///
/// The worker owns them and adds each response's grant when the response arrives
/// (MS-SMB2 3.2.5.1.4), whether or not its caller still waits for it: a caller that timed
/// out, or whose future was dropped, must not take the credits with it.
pub struct Credits {
    /// Number of credits available to the client at the moment, for the next requests.
    ///
    /// The worker closes it when the connection stops, which fails the calls waiting for
    /// credits and later ones. See `StopState`.
    available: Arc<Semaphore>,
    /// The number of credits granted to the client by the server, including the being-used ones.
    /// This field is used ONLY when large MTU is enabled.
    pool: AtomicU16,
    /// Whether large MTU was negotiated. Without it, the connection has a single credit.
    large_mtu: AtomicBool,
}

impl Default for Credits {
    fn default() -> Self {
        Self {
            available: Arc::new(Semaphore::new(1)),
            pool: AtomicU16::new(1),
            large_mtu: AtomicBool::new(false),
        }
    }
}

impl Credits {
    /// Sets whether large MTU was negotiated.
    pub(crate) fn negotiated(&self, large_mtu: bool) {
        self.large_mtu.store(large_mtu, Ordering::SeqCst);
    }

    /// The number of credits granted by the server, including the ones in use.
    pub(crate) fn pool_size(&self) -> u16 {
        self.pool.load(Ordering::SeqCst)
    }

    /// The semaphore of the available credits, to close when the connection stops.
    pub(crate) fn semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.available)
    }

    /// Waits for `count` credits and takes them. Fails once the connection stopped.
    ///
    /// They come back with a response, in [`Credits::response_received`], or in
    /// [`Credits::give_back`] if the request is never sent.
    #[maybe_async]
    pub(crate) async fn take(&self, count: u16) -> Result<(), AcquireError> {
        self.available.acquire_many(count as u32).await?.forget();
        Ok(())
    }

    /// Returns the credits of a request that was never sent.
    pub(crate) fn give_back(&self, count: u16) {
        self.available.add_permits(count as usize);
    }

    /// Adds the credits granted by a response, interim (STATUS_PENDING) or final.
    pub(crate) fn response_received(&self, header: &Header) {
        // The server grants the credits of an async request on its interim response, and none
        // on the final one (MS-SMB2 3.3.4.2, 3.3.4.3). Both carry the request's charge: count
        // it once.
        let is_async = header.flags.async_command();
        let interim = is_async && header.status == Status::Pending as u32;

        if self.large_mtu.load(Ordering::SeqCst) {
            let charged = if interim { 0 } else { header.credit_charge };
            self.add_granted(header.credit_request, charged);
        } else if (header.credit_request > 0 || !is_async)
            && self.available.available_permits() == 0
        {
            // A single credit, which makes the client wait for each response before the
            // next request. Never more, whatever the server grants.
            self.available.add_permits(1);
        }
    }

    /// Adds the credits a response granted, when large MTU is negotiated.
    ///
    /// MS-SMB2 3.2.5.1.4 has the client add every granted credit to its sequence
    /// window, and sets no upper bound. A server that keeps granting more than it
    /// charges would grow the counts without limit, so both are capped at
    /// [`u16::MAX`], and grants above the cap are dropped. Using fewer credits than
    /// granted is always allowed.
    fn add_granted(&self, granted_credits: u16, charged_credits: u16) {
        // Update the pool size: it grows by the EXTRA credits granted,
        // and shrinks when the server granted less credits than charged.
        // `fetch_update` is deprecated on nightly in favor of `update`, which
        // is not stable in the MSRV (1.93).
        #[allow(deprecated)]
        self.pool
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |pool| {
                Some(
                    pool.saturating_add(granted_credits)
                        .saturating_sub(charged_credits),
                )
            })
            .expect("the update closure always returns Some");

        // Return the credits to the pool, up to the cap.
        let room = (u16::MAX as usize).saturating_sub(self.available.available_permits());
        self.available
            .add_permits((granted_credits as usize).min(room));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::Credits;
    use smb_msg::{Header, Status};

    impl Credits {
        /// The credits available for new requests.
        pub(crate) fn available(&self) -> usize {
            self.available.available_permits()
        }
    }

    fn response(granted: u16, charged: u16, interim: bool) -> Header {
        let mut header = Header {
            credit_charge: charged,
            credit_request: granted,
            ..smb_msg::PlainRequest::new(smb_msg::EchoRequest::default().into()).header
        };
        if interim {
            header.to_async(1);
            header.status = Status::Pending as u32;
        }
        header
    }

    /// A server that grants the maximum on every response, while charging one credit.
    #[test]
    fn granted_credits_are_capped() {
        let credits = Credits::default();
        credits.negotiated(true);
        for _ in 0..(u16::MAX as u32 + 2) {
            credits.response_received(&response(u16::MAX, 1, false));
        }
        assert_eq!(credits.available(), u16::MAX as usize);
        assert_eq!(credits.pool_size(), u16::MAX - 1);
    }

    /// Every interim response adds its grant at once, and the charge counts once (#198).
    #[test]
    fn interim_response_grants_credits() {
        let credits = Credits::default();
        credits.negotiated(true);
        credits.response_received(&response(16, 16, true));
        assert_eq!(credits.available(), 1 + 16);
        credits.response_received(&response(15, 16, true));
        credits.response_received(&response(0, 16, false));
        assert_eq!(credits.available(), 1 + 16 + 15);
        assert_eq!(credits.pool_size(), 1 + 16 + 15 - 16);
    }

    /// Without large MTU there is one credit. The first response that grants credits gives it
    /// back, and a final async response, which grants none, doesn't add a second one.
    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn single_credit_without_large_mtu() {
        let credits = Credits::default();
        credits.take(1).await.unwrap();
        credits.response_received(&response(1, 0, true));
        assert_eq!(credits.available(), 1);

        credits.take(1).await.unwrap();
        let mut last = response(0, 0, true);
        last.status = Status::Success as u32;
        credits.response_received(&last);
        assert_eq!(credits.available(), 0);

        for _ in 0..2 {
            credits.response_received(&response(1, 0, false));
            assert_eq!(credits.available(), 1);
        }
    }
}
