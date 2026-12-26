use super::*;
use smb_msg::RequestContent;

/// After an ID is assigned, reusing it or returning its credits could corrupt
/// the channel's sequence window. Retire that channel if completion is unknown.
pub(crate) struct Dispatched {
    worker: Option<Arc<WorkerImpl>>,
    pub(crate) id: u64,
    pub(crate) length: usize,
}

impl Dispatched {
    pub(crate) fn is_terminal(response: &crate::Result<IncomingMessage>) -> bool {
        match response {
            Ok(msg) => msg.message.header.status != smb_msg::Status::Pending as u32,
            Err(
                Error::UnexpectedMessageStatus(status) | Error::ReceivedErrorMessage(status, _),
            ) => *status != smb_msg::Status::Pending as u32,
            Err(_) => false,
        }
    }

    pub(crate) fn complete(mut self) {
        self.worker = None;
    }
}

impl Drop for Dispatched {
    fn drop(&mut self) {
        let Some(worker) = self.worker.take() else {
            return;
        };
        #[cfg(not(feature = "single_threaded"))]
        worker.mark_stopped();
        #[cfg(feature = "async")]
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = worker.stop().await;
            });
        } else {
            worker.stop_without_runtime();
        }
        #[cfg(not(feature = "async"))]
        let _ = worker.stop();
    }
}

impl ConnectionMessageHandler {
    #[maybe_async]
    pub(crate) async fn send_adaptive(
        &self,
        mut msg: OutgoingMessage,
        data: Option<&[u8]>,
    ) -> crate::Result<Dispatched> {
        let worker = self.worker().ok_or(Error::ConnectionStopped)?;
        self.set_priority(&mut msg);
        let length = self.prepare_adaptive(&mut msg, data).await?;
        let sent = Dispatched {
            worker: Some(worker.clone()),
            id: msg.message.header.message_id,
            length,
        };
        #[cfg(not(feature = "single_threaded"))]
        worker.track_adaptive(sent.id).await?;
        worker.send(msg).await?;
        Ok(sent)
    }

    #[maybe_async]
    pub(super) async fn prepare_adaptive(
        &self,
        msg: &mut OutgoingMessage,
        data: Option<&[u8]>,
    ) -> crate::Result<usize> {
        let n = &self
            .conn_info
            .get()
            .ok_or(Error::ConnectionStopped)?
            .negotiation;
        let (length, maximum) = match (&mut msg.message.content, data) {
            (RequestContent::Read(r), None) => (&mut r.length, n.max_read_size),
            (RequestContent::Write(w), Some(bytes)) if bytes.len() >= w.length as usize => {
                (&mut w.length, n.max_write_size)
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "Invalid adaptive file request".into(),
                ));
            }
        };
        // MS-SMB2 2.1: allow for the larger data header (WRITE) and encryption transform.
        let frame = SmbTcpMessageHeader::MAX_LENGTH;
        let capacity = frame - 112 - 52;
        #[cfg(feature = "compress_lz4")]
        let capacity = if n.compression.is_some() {
            let max_output = lz4_flex::block::get_maximum_output_size(frame as usize) as u32;
            capacity - 16 - (max_output - frame)
        } else {
            capacity
        };
        let limit = (*length).min(maximum).min(capacity);
        if limit == 0 {
            return Err(Error::InvalidArgument("Empty transfer window".into()));
        }
        let large = n.caps.large_mtu();
        let wanted = if large {
            limit.div_ceil(Self::CREDIT_CALC_RATIO).min(u16::MAX as u32)
        } else {
            1
        };
        let first = self
            .curr_credits
            .acquire()
            .await
            .map_err(|_| Error::ConnectionStopped)?;
        let extra = (wanted - 1).min(self.curr_credits.available_permits() as u32);
        // Another sender may take the remaining credits; our first credit still guarantees progress.
        let more = if extra > 0 {
            self.curr_credits.try_acquire_many(extra).ok()
        } else {
            None
        };
        let cost = if more.is_some() { 1 + extra } else { 1 };
        *length = limit.min(cost * Self::CREDIT_CALC_RATIO);
        let sent = *length as usize;
        if let Some(bytes) = data {
            msg.additional_data = Some(Arc::from(&bytes[..sent]));
        }
        if large {
            self.request_credits(msg, cost as u16);
        }
        if self.curr_credits.is_closed() {
            return Err(Error::ConnectionStopped);
        }
        #[allow(deprecated)]
        let id = self
            .curr_msg_id
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |id| {
                id.checked_add(cost.into())
            })
            .map_err(|_| Error::InvalidState("Message ID space exhausted".into()))?;
        msg.message.header.message_id = id;
        #[cfg(not(feature = "async"))]
        let (mut first, mut more) = (first, more);
        first.forget();
        #[cfg(feature = "async")]
        if let Some(permit) = more {
            permit.forget();
        }
        #[cfg(not(feature = "async"))]
        if let Some(permit) = more.as_mut() {
            permit.forget();
        }
        Ok(sent)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        ConnectionMessageHandler,
        tests::{conn_info_for_test, handler_for_test},
    };
    use crate::msg_handler::{HandlerReference, OutgoingMessage};
    use smb_msg::*;
    use std::sync::{Arc, atomic::Ordering};

    pub(super) fn negotiated(
        credits: u16,
        large: bool,
        read: u32,
        write: u32,
    ) -> HandlerReference<ConnectionMessageHandler> {
        let handler = handler_for_test();
        let mut info = conn_info_for_test();
        let n = &mut Arc::get_mut(&mut info).unwrap().negotiation;
        n.caps = n.caps.with_large_mtu(large);
        n.max_read_size = read;
        n.max_write_size = write;
        handler.conn_info.set(info).unwrap();
        handler.add_granted_credits(credits - 1, 0);
        handler
    }

    pub(super) fn read(length: u32) -> OutgoingMessage {
        OutgoingMessage::new(
            ReadRequest {
                flags: ReadFlags::new(),
                length,
                offset: 1 << 32,
                file_id: FileId::FULL,
                minimum_count: 1,
            }
            .into(),
        )
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn adaptive_data_requests_progress_with_four_idle_credits() {
        const SIZE: u32 = 1 << 20;
        let bytes = vec![0; SIZE as usize];
        for credits in [16, 4] {
            let write = WriteRequest::new(0, FileId::FULL, WriteFlags::new(), SIZE);
            for (mut msg, data) in [
                (read(SIZE), None),
                (OutgoingMessage::new(write.into()), Some(bytes.as_slice())),
            ] {
                let handler = negotiated(credits, true, SIZE, SIZE);
                assert_eq!(
                    ConnectionMessageHandler::large_mtu_credit_charge(&msg.message.content)
                        .unwrap(),
                    16
                );
                let mut prepare = Box::pin(handler.prepare_adaptive(&mut msg, data));
                let state = futures::poll!(prepare.as_mut());
                drop(prepare);
                assert!(
                    matches!(state,std::task::Poll::Ready(Ok(n)) if n == credits as usize * 65536)
                );
                assert_eq!(handler.curr_credits.available_permits(), 0);
                assert_eq!(msg.message.header.credit_charge, credits);
                assert_eq!(msg.message.header.credit_request, 128);
                assert_eq!(
                    handler.curr_msg_id.load(Ordering::SeqCst),
                    u64::from(credits)
                );
            }
        }
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn adaptive_limits_payload_and_ids_to_actual_reservation() {
        for credits in [1u16, 2, 4, 8, 16, 32, 128] {
            let limit = u32::from(credits) * 65536;
            for size in [limit - 1, limit, limit + 1] {
                let handler = negotiated(credits, true, 16 << 20, 16 << 20);
                let mut msg = read(size);
                let expected = size.min(limit);
                let actual = handler.prepare_adaptive(&mut msg, None).await.unwrap();
                assert_eq!(actual, expected as usize);
                let req = msg.message.content.as_read().unwrap();
                assert_eq!((req.length, req.offset), (expected, 1 << 32));
                assert_eq!(msg.message.header.credit_charge, credits);
                assert_eq!(
                    handler.curr_msg_id.load(Ordering::SeqCst),
                    u64::from(credits)
                );
            }
        }
    }

    #[maybe_async::test(not(feature = "async"), async(feature = "async", tokio::test))]
    async fn adaptive_uses_directional_limits_and_copies_only_write_prefix() {
        for (large, max_read, max_write, expected_read, expected_write) in [
            (true, 70000, 80000, 70000, 80000),
            (false, 70000, 80000, 65536, 65536),
            (false, 5000, 9000, 5000, 9000),
        ] {
            let handler = negotiated(if large { 4 } else { 1 }, large, max_read, max_write);
            let mut msg = read(100000);
            let actual = handler.prepare_adaptive(&mut msg, None).await.unwrap();
            assert_eq!(actual, expected_read);
            handler.curr_credits.add_permits(if large { 2 } else { 1 });
            let mut msg = OutgoingMessage::new(
                WriteRequest::new(17, FileId::FULL, WriteFlags::new(), 100000).into(),
            );
            let mut data = vec![1; 100000];
            data[expected_write..].fill(2);
            let actual = handler
                .prepare_adaptive(&mut msg, Some(&data))
                .await
                .unwrap();
            assert_eq!(actual, expected_write);
            assert_eq!(
                msg.message.content.as_write().unwrap().length as usize,
                expected_write
            );
            assert_eq!(
                msg.additional_data.as_deref().unwrap(),
                &data[..expected_write]
            );
            assert_eq!(msg.message.header.credit_charge, if large { 2 } else { 0 });
        }
    }

    #[cfg(feature = "async")]
    #[tokio::test]
    async fn adaptive_wait_is_cancellable_and_competitors_cannot_overspend() {
        let handler = negotiated(2, true, 1 << 20, 1 << 20);
        let mut first = read(1);
        handler.prepare_adaptive(&mut first, None).await.unwrap();
        let mut second = read(1 << 20);
        let actual = handler.prepare_adaptive(&mut second, None).await.unwrap();
        assert_eq!(actual, 65536);
        let mut third = read(1 << 20);
        let mut pending = Box::pin(handler.prepare_adaptive(&mut third, None));
        assert!(futures::poll!(pending.as_mut()).is_pending());
        drop(pending);
        assert_eq!(handler.curr_msg_id.load(Ordering::SeqCst), 2);
        handler.add_granted_credits(8, 2);
        let actual = handler.prepare_adaptive(&mut third, None).await.unwrap();
        assert_eq!(actual, 8 * 65536);
        handler.add_granted_credits(1, 8);
        let actual = handler
            .prepare_adaptive(&mut read(1 << 20), None)
            .await
            .unwrap();
        assert_eq!(actual, 65536);
    }
}

#[cfg(all(test, feature = "async"))]
mod lifecycle {
    use super::tests::{negotiated, read};
    use super::*;
    use crate::connection::worker::tests::{Step, serve, start_worker};
    use std::time::Duration;

    #[tokio::test]
    async fn adaptive_stop_wakes_zero_credit_waiter() {
        let handler = negotiated(1, true, 1 << 20, 1 << 20);
        let worker = start_worker(serve(vec![Step::WaitForData])).await;
        handler.attach_worker(worker.clone()).unwrap();
        handler.curr_credits.acquire().await.unwrap().forget();
        let mut msg = read(100);
        let mut waiting = Box::pin(handler.prepare_adaptive(&mut msg, None));
        assert!(futures::poll!(waiting.as_mut()).is_pending());
        worker.stop().await.unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), waiting)
                .await
                .unwrap(),
            Err(Error::ConnectionStopped)
        ));
        assert_eq!(handler.curr_msg_id.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn adaptive_invalidates_only_channel_with_unresolved_id() {
        let handler = negotiated(1, true, 1 << 20, 1 << 20);
        let other = negotiated(1, true, 1 << 20, 1 << 20);
        let worker = start_worker(serve(vec![Step::WaitForData])).await;
        handler.attach_worker(worker.clone()).unwrap();
        let mut msg = read(100);
        msg.message.header.flags.set_signed(true);
        assert!(handler.send_adaptive(msg, None).await.is_err());
        assert_eq!(handler.curr_msg_id.load(Ordering::SeqCst), 1);
        assert!(worker.stopped());
        assert!(handler.curr_credits.is_closed());
        assert_eq!(
            other.prepare_adaptive(&mut read(100), None).await.unwrap(),
            100
        );
    }

    #[tokio::test]
    async fn adaptive_counter_exhaustion_refunds_before_id_assignment() {
        let handler = negotiated(4, true, 1 << 20, 1 << 20);
        handler.curr_msg_id.store(u64::MAX - 2, Ordering::SeqCst);
        assert!(
            handler
                .prepare_adaptive(&mut read(1 << 20), None)
                .await
                .is_err()
        );
        assert_eq!(handler.curr_msg_id.load(Ordering::SeqCst), u64::MAX - 2);
        assert_eq!(handler.curr_credits.available_permits(), 4);
    }
}

#[cfg(all(test, not(feature = "async")))]
mod sync_tests {
    use super::tests::{negotiated, read};
    use super::{Error, Worker};
    use crate::connection::worker::tests::{serve, start_worker};
    #[test]
    fn adaptive_stop_closes_credit_waits() {
        let handler = negotiated(1, true, 1 << 20, 1 << 20);
        let worker = start_worker(serve(vec![]));
        handler.attach_worker(worker.clone()).unwrap();
        let _ = worker.stop();
        assert!(handler.curr_credits.is_closed());
        assert!(matches!(
            handler.prepare_adaptive(&mut read(1), None),
            Err(Error::ConnectionStopped)
        ));
    }
}

#[cfg(all(test, feature = "async"))]
mod async_tests {
    use super::tests::{negotiated, read};
    use super::*;
    use crate::{
        connection::worker::tests::{echo_response, start_worker},
        session::{SessionAndChannel, SessionInfo, SessionMessageHandler},
    };
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::Duration,
    };

    #[tokio::test]
    async fn adaptive_competing_waiters_reserve_disjoint_ranges() {
        let handler = negotiated(1, true, 1 << 20, 1 << 20);
        handler.curr_credits.acquire().await.unwrap().forget();
        let mut a = read(1 << 20);
        let mut b = read(1 << 20);
        let mut first = Box::pin(handler.prepare_adaptive(&mut a, None));
        let mut second = Box::pin(handler.prepare_adaptive(&mut b, None));
        assert!(futures::poll!(first.as_mut()).is_pending());
        assert!(futures::poll!(second.as_mut()).is_pending());
        handler.add_granted_credits(4, 1);
        assert_eq!(first.await.unwrap(), 3 * 65536);
        assert_eq!(second.await.unwrap(), 65536);
        assert_eq!(
            (a.message.header.message_id, b.message.header.message_id),
            (0, 3)
        );
        assert_eq!(handler.curr_credits.available_permits(), 0);
    }

    fn replies() -> (Vec<u8>, Vec<u8>) {
        let mut frame = echo_response(0);
        frame.resize(84, 0);
        frame[..4].copy_from_slice(&80u32.to_be_bytes());
        frame[10] = 1;
        frame[16] = 9;
        frame[18] = 2;
        frame[20] = 3; // SERVER_TO_REDIR | ASYNC_COMMAND
        frame[36] = 1; // AsyncId
        frame[44] = 1;
        // All credits arrive on STATUS_PENDING, none on the final reply.
        let mut interim = frame[..77].to_vec();
        interim[..4].copy_from_slice(&73u32.to_be_bytes());
        interim[12..16].copy_from_slice(&(smb_msg::Status::Pending as u32).to_le_bytes());
        interim[68] = 9;

        frame[18] = 0;
        frame[68] = 17;
        frame[72] = 7;
        (interim, frame)
    }

    #[tokio::test]
    async fn adaptive_drop_after_id_before_enqueue_sends_nothing() {
        let handler = negotiated(1, true, 1 << 20, 1 << 20);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let worker = start_worker(listener.local_addr().unwrap()).await;
        handler.attach_worker(worker.clone()).unwrap();
        let mut socket = listener.accept().unwrap().0;
        let guard = worker.state.lock().await.unwrap();
        let msg = OutgoingMessage::new(
            smb_msg::WriteRequest::new(0, smb_msg::FileId::FULL, smb_msg::WriteFlags::new(), 1)
                .into(),
        );
        let mut pending = Box::pin(handler.send_adaptive(msg, Some(&[1])));
        assert!(futures::poll!(pending.as_mut()).is_pending());
        assert_eq!(handler.curr_msg_id.load(Ordering::SeqCst), 1);
        assert_eq!(handler.curr_credits.available_permits(), 0);
        drop(pending);
        assert!(worker.stopped() && handler.curr_credits.is_closed());
        drop(guard);
        let received = tokio::task::spawn_blocking(move || {
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket.read(&mut [0]).unwrap()
        })
        .await
        .unwrap();
        assert_eq!(received, 0);
    }

    #[tokio::test]
    async fn adaptive_duplicate_final_does_not_double_grants() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let worker = start_worker(listener.local_addr().unwrap()).await;
        worker.track_adaptive(0).await.unwrap();
        let (_, mut frame) = replies();
        frame[18] = 1;
        for _ in 0..2 {
            worker
                .incoming_data_callback(Ok(frame[4..].to_vec()))
                .await
                .unwrap();
        }
        let response = worker.receive_next(&ReceiveOptions::default()).await;
        assert!(matches!(response, Err(Error::InvalidMessage(_))));
        worker.stop().await.unwrap();
    }

    #[tokio::test]
    async fn adaptive_mismatched_pending_is_not_overwritten_by_final() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let worker = start_worker(listener.local_addr().unwrap()).await;
        worker.track_adaptive(0).await.unwrap();
        let (interim, frame) = replies();
        let mut wrong = interim.clone();
        wrong[36] = 2;
        for response in [interim, wrong, frame] {
            worker
                .incoming_data_callback(Ok(response[4..].to_vec()))
                .await
                .unwrap();
        }
        let response = worker.receive_next(&ReceiveOptions::default()).await;
        assert!(matches!(response, Err(Error::InvalidMessage(_))));
        worker.stop().await.unwrap();
    }

    #[tokio::test]
    async fn adaptive_early_interim_and_final_both_survive_before_receive() {
        let handler = negotiated(1, true, 1 << 20, 1 << 20);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let worker = start_worker(listener.local_addr().unwrap()).await;
        handler.attach_worker(worker.clone()).unwrap();
        let msg = OutgoingMessage::new(
            smb_msg::WriteRequest::new(0, smb_msg::FileId::FULL, smb_msg::WriteFlags::new(), 1)
                .into(),
        );
        let sent = handler.send_adaptive(msg, Some(&[1])).await.unwrap();
        let (interim, frame) = replies();
        for response in [interim, frame] {
            worker
                .incoming_data_callback(Ok(response[4..].to_vec()))
                .await
                .unwrap();
        }
        handler
            .recvo(
                ReceiveOptions::default()
                    .with_msg_id(sent.id)
                    .with_allow_async(true),
            )
            .await
            .unwrap();
        sent.complete();
        assert_eq!(handler.curr_credits.available_permits(), 2);
        worker.stop().await.unwrap();
    }

    #[tokio::test]
    async fn adaptive_stop_reports_connection_stopped_to_legacy_senders() {
        for large in [false, true] {
            let handler = negotiated(1, large, 65536, 65536);
            handler.curr_credits.close();
            let result = handler.process_sequence_outgoing(&mut read(1)).await;
            assert!(matches!(result, Err(Error::ConnectionStopped)));
        }
    }

    #[tokio::test]
    async fn adaptive_unresolved_pending_does_not_complete_dispatch() {
        let response = Err(Error::UnexpectedMessageStatus(
            smb_msg::Status::Pending as u32,
        ));
        assert!(!Dispatched::is_terminal(&response));
        let eof = Err(Error::UnexpectedMessageStatus(
            smb_msg::Status::U32_END_OF_FILE,
        ));
        assert!(Dispatched::is_terminal(&eof));
    }

    #[tokio::test]
    async fn adaptive_large_frames_fit_transport() {
        let handler = negotiated(256, true, 1 << 24, 1 << 24);
        let mut msg = read(1 << 24);
        msg.encrypt = true;
        let length = handler.prepare_adaptive(&mut msg, None).await.unwrap();
        assert!(length > 1 << 20 && length + 80 + 52 < 1 << 24);
    }

    #[tokio::test]
    async fn adaptive_late_write_response_replenishes_credits_after_drop() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let handler = negotiated(1, true, 1 << 20, 1 << 20);
        let worker = start_worker(listener.local_addr().unwrap()).await;
        handler.attach_worker(worker.clone()).unwrap();
        let mut info = crate::connection::tests::conn_info_for_test();
        Arc::get_mut(&mut info)
            .unwrap()
            .config
            .allow_unsigned_guest_access = true;
        let mut session = SessionInfo::new(1);
        session.setup(&[0; 16], &Some([0; 64]), &info).unwrap();
        let setup = Arc::new(RwLock::new(SessionAndChannel::new(
            1,
            Arc::new(RwLock::new(session)),
        )));
        let channel = ChannelMessageHandler::make_for_setup(&setup, &handler)
            .await
            .unwrap();
        let session =
            HandlerReference::new(SessionMessageHandler::new(HandlerReference::new(channel)));
        let tree = crate::tree::tests::open_tree(&session);
        let mut socket = listener.accept().unwrap().0;
        let data = vec![3; 1 << 20];
        let msg = OutgoingMessage::new(
            smb_msg::WriteRequest::new(
                1 << 32,
                smb_msg::FileId::FULL,
                smb_msg::WriteFlags::new(),
                1 << 20,
            )
            .into(),
        );
        let mut pending = Box::pin(tree.handler.adaptive_io(msg, Some(&data)));
        assert!(futures::poll!(pending.as_mut()).is_pending());
        drop(pending);
        assert_eq!(handler.curr_credits.available_permits(), 0);
        tokio::time::timeout(Duration::from_secs(3), async {
            while !worker.state.lock().await.unwrap().awaiting.contains_key(&0) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let socket = tokio::task::spawn_blocking(move || {
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut size = [0; 4];
            socket.read_exact(&mut size).unwrap();
            assert_eq!(u32::from_be_bytes(size), 112 + 65536);
            let mut payload = vec![0; 112 + 65536];
            socket.read_exact(&mut payload).unwrap();
            assert_eq!(&payload[68..72], &65536u32.to_le_bytes());
            assert_eq!(&payload[72..80], &(1u64 << 32).to_le_bytes());
            assert_eq!(&payload[112..], &data[..65536]);
            let (interim, frame) = replies();
            socket.write_all(&interim).unwrap();
            socket.write_all(&frame).unwrap();
            socket
        })
        .await
        .unwrap();
        let permit =
            tokio::time::timeout(Duration::from_secs(3), handler.curr_credits.acquire_many(2))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(handler.curr_credits.available_permits(), 0);
        drop(permit);
        assert_eq!(handler.curr_msg_id.load(Ordering::SeqCst), 1);
        worker.stop().await.unwrap();
        drop(socket);
    }
}
