//! Shared bounded DATA sending for TCP and IP streams.
use bytes::Bytes;
use h2::SendStream;
use std::{
    future::poll_fn,
    io,
    task::{Context, Poll},
};

pub(crate) fn poll_capacity(
    output: &mut SendStream<Bytes>,
    cx: &mut Context<'_>,
    wanted: usize,
) -> Poll<io::Result<usize>> {
    output.reserve_capacity(wanted);
    loop {
        match std::task::ready!(output.poll_capacity(cx)) {
            Some(Ok(0)) => continue,
            Some(Ok(n)) => return Poll::Ready(Ok(n.min(wanted))),
            Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
            None => {
                // Capacity ends on both a reset and a lost socket. Preserve
                // the peer's CANCEL even if the receive half saw it first.
                return Poll::Ready(Err(match reset(output, cx) {
                    Some(e) => io::Error::other(e),
                    None => io::Error::new(io::ErrorKind::BrokenPipe, "H2 stream closed"),
                }));
            }
        }
    }
}

fn reset(output: &mut SendStream<Bytes>, cx: &mut Context<'_>) -> Option<h2::Error> {
    match output.poll_reset(cx) {
        Poll::Ready(Ok(code)) => Some(code.into()),
        Poll::Ready(Err(error)) => Some(error),
        Poll::Pending => None,
    }
}

pub(crate) async fn send(
    output: &mut SendStream<Bytes>,
    mut data: Bytes,
) -> crate::error::Result<()> {
    while !data.is_empty() {
        let wanted = data.len().min(crate::CHUNK);
        let n = poll_fn(|cx| poll_capacity(output, cx, wanted))
            .await
            .map_err(|e| match e.downcast::<h2::Error>() {
                Ok(error) => crate::error::Error::established_h2(error),
                Err(io) => crate::error::Error::Io(io),
            })?;
        if let Err(e) = output.send_data(data.split_to(n), false) {
            let error =
                reset(output, &mut Context::from_waker(std::task::Waker::noop())).unwrap_or(e);
            return Err(crate::error::Error::established_h2(error));
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    #[tokio::test]
    async fn h2_send_distinguishes_cancel_from_an_ended_transport() {
        let (local, remote) = tokio::io::duplex(8192);
        let (client, server) =
            tokio::join!(h2::client::handshake(local), h2::server::handshake(remote));
        let (mut request, driver) = client.unwrap();
        let task = tokio::spawn(driver);
        let mut conn = server.unwrap();
        let server = tokio::spawn(async move {
            for reason in [h2::Reason::CANCEL, h2::Reason::NO_ERROR] {
                let (_, mut reply) = conn.accept().await.unwrap().unwrap();
                let mut out = reply.send_response(http::Response::new(()), false).unwrap();
                out.send_reset(reason);
            }
            let _ = conn.accept().await;
        });
        for cancelled in [true, false] {
            request = request.ready().await.unwrap();
            let (reply, mut output) = request
                .send_request(
                    http::Request::get("https://localhost/").body(()).unwrap(),
                    false,
                )
                .unwrap();
            if let Ok(response) = reply.await {
                let _ = response.into_body().data().await;
            }
            let result = send(&mut output, Bytes::from_static(b"test"))
                .await
                .unwrap_err();
            if cancelled {
                assert!(matches!(result, Error::PeerCancelled), "{result:?}");
            } else {
                assert!(result.permits_transport_fallback(), "{result:?}");
            }
        }
        drop(request);
        task.abort();
        server.abort();
    }
}
