//! 비동기 링크: TCP 위에서 하이브리드 PQ 핸드셰이크 후 고정 길이 AEAD 프레임을 주고받는다.

use std::sync::Arc;
use std::time::Duration;

use mosaic_core::crypto::DecapKey;
use mosaic_core::wire::{self as W, Opener, Sealer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::NetError;

const HS_TIMEOUT: Duration = Duration::from_secs(10);

/// 송신 반쪽. 여러 태스크가 공유한다 (Mutex로 프레임 순서를 직렬화).
pub struct LinkTx {
    inner: Mutex<(Sealer, OwnedWriteHalf)>,
    closed: std::sync::atomic::AtomicBool,
    /// 핸드셰이크의 채널 바인딩 (F_AUTH 서명 대상)
    pub binding: [u8; 32],
}

impl LinkTx {
    pub async fn send(&self, ftype: u8, body: &[u8]) -> Result<(), NetError> {
        let mut g = self.inner.lock().await;
        let ct = g.0.seal(ftype, body)?;
        if let Err(e) = g.1.write_all(&ct).await {
            self.closed.store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(e.into());
        }
        Ok(())
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn mark_closed(&self) {
        self.closed.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

pub struct LinkRx {
    opener: Opener,
    r: OwnedReadHalf,
    buf: Vec<u8>,
}

impl LinkRx {
    pub async fn recv(&mut self) -> Result<(u8, Vec<u8>), NetError> {
        self.r.read_exact(&mut self.buf).await?;
        Ok(self.opener.open(&self.buf)?)
    }
}

fn split(codec: W::FrameCodec, stream: TcpStream) -> (Arc<LinkTx>, LinkRx) {
    let _ = stream.set_nodelay(true);
    let binding = codec.binding();
    let (sealer, opener) = codec.into_split();
    let (r, w) = stream.into_split();
    (
        Arc::new(LinkTx { inner: Mutex::new((sealer, w)), closed: false.into(), binding }),
        LinkRx { opener, r, buf: vec![0u8; W::FRAME_CT] },
    )
}

async fn initiate(
    mut stream: TcpStream,
    static_x: &[u8; 32],
    static_kem: &[u8],
) -> Result<(Arc<LinkTx>, LinkRx), NetError> {
    let ini = W::Initiator::new(static_x, static_kem)?;
    stream.write_all(&ini.msg1).await?;
    let mut msg2 = [0u8; W::MSG2_LEN];
    timeout(HS_TIMEOUT, stream.read_exact(&mut msg2)).await.map_err(|_| NetError::Timeout)??;
    let keys = ini.finish(&msg2)?;
    Ok(split(W::FrameCodec::new(keys), stream))
}

pub async fn connect(
    host: &str,
    port: u16,
    static_x: &[u8; 32],
    static_kem: &[u8],
) -> Result<(Arc<LinkTx>, LinkRx), NetError> {
    let stream = timeout(HS_TIMEOUT, TcpStream::connect((host, port))).await.map_err(|_| NetError::Timeout)??;
    initiate(stream, static_x, static_kem).await
}

/// 엔드포인트 입구: 응답자가 먼저 공개키 묶음을 보내고, 개시자는 32바이트 지문으로 검증한다.
pub async fn connect_pinned(mut stream: TcpStream, fingerprint: &[u8]) -> Result<(Arc<LinkTx>, LinkRx), NetError> {
    let mut bundle = vec![0u8; W::BUNDLE_LEN];
    timeout(HS_TIMEOUT, stream.read_exact(&mut bundle)).await.map_err(|_| NetError::Timeout)??;
    if !mosaic_core::crypto::ct_eq(&W::bundle_fingerprint(&bundle[..32], &bundle[32..]), fingerprint) {
        return Err(NetError::Proto("endpoint key fingerprint mismatch"));
    }
    let x: [u8; 32] = bundle[..32].try_into().map_err(|_| NetError::Proto("bundle"))?;
    initiate(stream, &x, &bundle[32..]).await
}

pub async fn accept(mut stream: TcpStream, x_sk: &[u8; 32], kem: &DecapKey) -> Result<(Arc<LinkTx>, LinkRx), NetError> {
    let mut msg1 = vec![0u8; W::MSG1_LEN];
    timeout(HS_TIMEOUT, stream.read_exact(&mut msg1)).await.map_err(|_| NetError::Timeout)??;
    let (msg2, keys) = W::respond(&msg1, x_sk, kem)?;
    stream.write_all(&msg2).await?;
    Ok(split(W::FrameCodec::new(keys), stream))
}

pub async fn accept_pinned(
    mut stream: TcpStream,
    x_sk: &[u8; 32],
    kem: &DecapKey,
    kem_pk: &[u8],
) -> Result<(Arc<LinkTx>, LinkRx), NetError> {
    let mut bundle = mosaic_core::crypto::x25519_pub(x_sk).to_vec();
    bundle.extend_from_slice(kem_pk);
    stream.write_all(&bundle).await?;
    accept(stream, x_sk, kem).await
}
