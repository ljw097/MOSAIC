//! 로컬 SOCKS5 프록시 (RFC 1928 CONNECT, RFC 1929 사용자명 = 격리 키). 도메인은 출구에서 해석한다 (socks5h).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::client::Client;
use crate::NetError;

/// 동시에 받는 SOCKS 연결 수
pub const MAX_CONNS: usize = 1024;
/// 인사부터 CONNECT 요청까지 끝내야 하는 시간
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// 연결 수에 상한을 두고, 핸드셰이크에 제한 시간을 둔다. 데이터를 보내지 않고 소켓을 열어 두는 것만으로 태스크와
/// 소켓을 쌓지 못하게 (외부 감사 F-02). SOCKS 사용자명은 인증이 아니라 격리 키이므로 루프백에만 묶어야 한다.
pub async fn serve(client: Arc<Client>, listener: TcpListener) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
    loop {
        let Ok((s, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else { continue }; // 넘치면 바로 닫는다
        let c = client.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle(c, s).await;
        });
    }
}

async fn handle(client: Arc<Client>, mut s: TcpStream) -> Result<(), NetError> {
    let Some((host, port, isolation)) = guarded_handshake(&mut s).await else { return Ok(()) };
    connect(client, s, host, port, isolation).await
}

/// 제한 시간 안에 끝난 핸드셰이크만 받는다
async fn guarded_handshake(s: &mut TcpStream) -> Option<(String, u16, String)> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(s)).await.ok()?.ok()?
}

/// SOCKS5 인사·인증·CONNECT 요청을 읽는다. 끝까지 읽으면 (host, port, 격리 키)
async fn handshake(s: &mut TcpStream) -> Result<Option<(String, u16, String)>, NetError> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        return Ok(None);
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    s.read_exact(&mut methods).await?;
    let mut isolation = String::new();
    if methods.contains(&2) {
        s.write_all(&[5, 2]).await?;
        let mut v = [0u8; 2];
        s.read_exact(&mut v).await?;
        let mut user = vec![0u8; v[1] as usize];
        s.read_exact(&mut user).await?;
        let mut pl = [0u8; 1];
        s.read_exact(&mut pl).await?;
        let mut pass = vec![0u8; pl[0] as usize];
        s.read_exact(&mut pass).await?;
        isolation = format!("user:{}", String::from_utf8_lossy(&user));
        s.write_all(&[1, 0]).await?;
    } else if methods.contains(&0) {
        s.write_all(&[5, 0]).await?;
    } else {
        s.write_all(&[5, 0xff]).await?;
        return Ok(None);
    }
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut h = vec![0u8; l[0] as usize];
            s.read_exact(&mut h).await?;
            String::from_utf8_lossy(&h).into_owned()
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            Ipv6Addr::from(a).to_string()
        }
        _ => return Ok(None),
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await?;
    let port = u16::from_be_bytes(p);
    if req[1] != 1 {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(None);
    }
    Ok(Some((host, port, isolation)))
}

async fn connect(
    client: Arc<Client>,
    mut s: TcpStream,
    host: String,
    port: u16,
    isolation: String,
) -> Result<(), NetError> {
    let iso = if isolation.is_empty() { host.clone() } else { isolation };
    let stream = match client.open_stream(&host, port, &iso).await {
        Ok(st) => st,
        Err(e) => {
            tracing::debug!("open {host}:{port} failed: {e}"); // 목적지는 디버그 로그에만 (사용자 저널에 방문 기록을 남기지 않게)
            s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
    };
    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let (mut r, mut w) = s.into_split();
    let (mut reader, writer) = stream.into_split();
    // 양방향을 동시에: 한쪽이 끝나도 다른 쪽은 계속된다 (반쯤 닫기)
    let up = async move {
        let mut buf = vec![0u8; 16384];
        loop {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if writer.write(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        writer.close();
    };
    let down = async move {
        loop {
            match reader.read().await {
                Ok(d) if !d.is_empty() => {
                    if w.write_all(&d).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
        let _ = w.shutdown().await;
    };
    tokio::join!(up, down);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        (c, l.accept().await.unwrap().0)
    }

    /// F-02: a client that connects and sends nothing is dropped after the handshake timeout.
    #[tokio::test(start_paused = true)]
    async fn silent_clients_time_out() {
        let (_c, mut s) = pair().await;
        let t = tokio::time::Instant::now();
        assert!(guarded_handshake(&mut s).await.is_none());
        assert!(t.elapsed() >= HANDSHAKE_TIMEOUT);
    }

    #[tokio::test]
    async fn handshake_parses_connect_with_isolation() {
        let (mut c, mut s) = pair().await;
        tokio::spawn(async move {
            c.write_all(&[5, 1, 2]).await.unwrap();
            let mut r = [0u8; 2];
            c.read_exact(&mut r).await.unwrap();
            c.write_all(&[1, 3, b'b', b'o', b'b', 1, b'x']).await.unwrap();
            c.read_exact(&mut r).await.unwrap();
            c.write_all(&[5, 1, 0, 3, 7]).await.unwrap();
            c.write_all(b"ex.test").await.unwrap();
            c.write_all(&443u16.to_be_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let got = guarded_handshake(&mut s).await.unwrap();
        assert_eq!(got, ("ex.test".to_string(), 443, "user:bob".to_string()));
    }
}
