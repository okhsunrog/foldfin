//! Run with cargo test --release --test library performance -- --ignored --nocapture --test-threads=1
//! Assertions cover data integrity. Timing depends on the machine and is reported separately.
use super::*;

// Local proxy, fixed 50 ms delay in each direction with pipelined reads.
async fn lag(mut rd: tokio::net::tcp::OwnedReadHalf, mut wr: tokio::net::tcp::OwnedWriteHalf) {
    let (tx, mut rx) = mpsc::channel::<(tokio::time::Instant, Vec<u8>)>(2048);
    let read = async move {
        loop {
            let mut buf = vec![0; 16384];
            let Ok(n) = rd.read(&mut buf).await else {
                break;
            };
            if n == 0 {
                break;
            }
            buf.truncate(n);
            if tx
                .send((tokio::time::Instant::now() + Duration::from_millis(50), buf))
                .await
                .is_err()
            {
                break;
            }
        }
    };
    let write = async move {
        while let Some((time, buf)) = rx.recv().await {
            tokio::time::sleep_until(time).await;
            if wr.write_all(&buf).await.is_err() {
                break;
            }
        }
    };
    tokio::join!(read, write);
}

async fn via_lag(f: &Fixture, relays: &mut tokio::task::JoinSet<()>) -> Client {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (down, _) = listener.accept().await.unwrap();
    let up = TcpStream::connect(f.address).await.unwrap();
    up.set_nodelay(true).unwrap();
    down.set_nodelay(true).unwrap();
    let (dr, dw) = down.into_split();
    let (ur, uw) = up.into_split();
    relays.spawn(lag(dr, uw));
    relays.spawn(lag(ur, dw));
    Client::connect_over(
        ClientConfig {
            authority: "localhost:8443".into(),
            server_name: "localhost".into(),
            credential: Credential::bearer(TOKEN).unwrap(),
            additional_ca_pem: Some(f.certificate.clone()),
        },
        c,
    )
    .await
    .unwrap()
}

async fn measure(c: &Client, label: &str) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut flow = c
        .open_tcp(&l.local_addr().unwrap().to_string())
        .await
        .unwrap();
    let (mut upstream, _) = l.accept().await.unwrap();
    let payload = vec![51; 1024 * 1024];
    let mut recv = vec![0; payload.len()];
    let start = std::time::Instant::now();
    timeout(Duration::from_secs(8), async {
        let (a, b) = tokio::join!(
            async {
                flow.write_all(&payload).await.unwrap();
                flow.shutdown().await
            },
            upstream.read_exact(&mut recv)
        );
        a.unwrap();
        b.unwrap();
    })
    .await
    .unwrap();
    let t = start.elapsed();
    assert_eq!(payload, recv);
    println!(
        "{label} 1MiB {t:?} {:.1} Mbit/s",
        payload.len() as f64 * 8e-6 / t.as_secs_f64()
    );
}
#[tokio::test]
#[ignore = "release measurement with artificial 100 ms RTT"]
async fn h2_receive_credit() {
    let mut relays = tokio::task::JoinSet::new();
    let f = Fixture::new(None).await;
    let mut clients = vec![];
    for _ in 0..5 {
        let c = via_lag(&f, &mut relays).await;
        c.probe().await.unwrap();
        clients.push(c);
    }
    measure(&clients[0], "first").await;
    measure(&clients[4], "fifth").await;
    clients.remove(0).stop().await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    measure(&clients[3], "fifth after first closed").await;
    let fresh = via_lag(&f, &mut relays).await;
    fresh.probe().await.unwrap();
    measure(&fresh, "fresh after first closed").await;
    fresh.stop().await.unwrap();
    for c in clients {
        c.stop().await.unwrap();
    }
    f.stop().await;
    relays.shutdown().await;
}

#[tokio::test]
#[ignore = "release measurement of per-peer dispatch"]
async fn router_dispatch() {
    use foldfin::{admission::PeerId, router::Router};
    use std::future::poll_fn;
    const PACKETS: usize = 131_072;
    for n in [1_u8, 16, 128] {
        let (dev, inject, _rx) = device(Arc::new(AtomicUsize::new(0)));
        let mut router = Router::start(dev);
        let mut peers = Vec::new();
        for suffix in 1..=n {
            let mut p = router
                .peer(
                    PeerId::new(format!("peer-{suffix}")).unwrap(),
                    config("198.18.0.254", &format!("198.18.0.{suffix}")),
                )
                .unwrap()
                .open()
                .unwrap();
            assert!(
                p.recv
                    .poll_recv(
                        &mut Context::from_waker(std::task::Waker::noop()),
                        &mut [0; 1500]
                    )
                    .is_pending()
            );
            peers.push(p);
        }
        let mut buffer = [0u8; 1500];
        let start = std::time::Instant::now();
        for _ in 0..(PACKETS / usize::from(n)) {
            for suffix in 1..=n {
                inject
                    .send(packet([198, 18, 0, 254], [198, 18, 0, suffix]))
                    .unwrap();
            }
            for (i, peer) in peers.iter_mut().enumerate() {
                poll_fn(|cx| peer.recv.poll_recv(cx, &mut buffer))
                    .await
                    .unwrap();
                assert_eq!(buffer[19], i as u8 + 1);
            }
        }
        println!(
            "router {n} {:.0} pps",
            PACKETS as f64 / start.elapsed().as_secs_f64()
        );
        router.stop().await.unwrap();
    }
}
