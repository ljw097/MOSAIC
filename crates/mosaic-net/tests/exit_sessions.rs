//! Exit session memory (review round 7): a session's first cell must be C_OPEN, SURB sets are capped per session
//! and by an exit-wide byte budget, and unopened sessions can't hold memory.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use mosaic_core::cells::{self as K, Cell};
use mosaic_core::crypto as C;
use mosaic_core::sphinx::{self as S, Hop, HopKey, Routing};
use mosaic_net::current_epoch;
use mosaic_net::exit::{ExitService, Mode, MAX_SURB_SETS};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::sleep;

fn surb_cell(sid: [u8; 16], seq: u32, sets: usize) -> Cell {
    let key = HopKey::generate();
    let hops = [Hop { node_id: C::rand_bytes(), bundle: key.public.clone() }];
    let routes = [Routing::new(S::DELIVER_MAILBOX, 0, &C::rand_bytes::<16>(), &C::rand_bytes::<8>())];
    let set: Vec<S::Surb> = (0..4).map(|_| S::create_surb(&hops, &routes).unwrap().0).collect();
    let all: Vec<Vec<S::Surb>> = (0..sets).map(|_| set.clone()).collect();
    Cell { kind: K::C_SURBS, session: sid, seq, data: K::pack_surb_sets(&all, current_epoch() as u32) }
}

fn exit() -> std::sync::Arc<ExitService> {
    let (tx, mut rx) = mpsc::channel(4096);
    tokio::spawn(async move { while rx.recv().await.is_some() {} });
    ExitService::new(Mode::Exit { allow_private: true, upstream: None }, tx, None)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn surbs_before_open_are_refused() {
    let x = exit();
    let sid = C::rand_bytes();
    x.on_cell(surb_cell(sid, 0, 3)); // no C_OPEN: the first cell must open the session
    sleep(Duration::from_millis(200)).await;
    assert_eq!(x.session_count(), 0, "a session that doesn't start with C_OPEN is torn down");
    assert_eq!(x.budget.used(), 0);
    // Cells that arrive ahead of seq 0 wait in a small buffer only.
    let sid = C::rand_bytes();
    for seq in 1..200 {
        x.on_cell(surb_cell(sid, seq, 1));
    }
    sleep(Duration::from_millis(300)).await;
    assert!(x.budget.used() <= mosaic_net::exit::MAX_UP_BUFFER_UNOPENED * 32 * 1024, "{}", x.budget.used());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn surb_sets_are_capped_per_session() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut keep = vec![];
        while let Ok((s, _)) = l.accept().await {
            keep.push(s);
        }
    });
    let x = exit();
    let sid = C::rand_bytes();
    let open = serde_json::to_vec(&serde_json::json!({"host": "127.0.0.1", "port": port})).unwrap();
    x.on_cell(Cell { kind: K::C_OPEN, session: sid, seq: 0, data: open });
    for seq in 1..=40 {
        x.on_cell(surb_cell(sid, seq, 4)); // 160 sets offered
    }
    sleep(Duration::from_millis(500)).await;
    let n = x.test_surb_sets(&sid).await.unwrap();
    assert!(n <= MAX_SURB_SETS, "{n} sets kept");
    assert!(x.budget.used() <= MAX_SURB_SETS * 4 * S::SURB_LEN + 64 * 1024, "{}", x.budget.used());
}

/// Review: sessions that never opened leave no closed-id record, so cells with fresh ids can't grow that table.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unopened_sessions_leave_no_closed_record() {
    let x = exit();
    for _ in 0..500 {
        x.on_cell(surb_cell(C::rand_bytes(), 0, 1));
    }
    sleep(Duration::from_millis(500)).await;
    assert_eq!(x.session_count(), 0);
    assert_eq!(x.closed_count(), 0, "nothing to protect against replay: nothing recorded");
}
