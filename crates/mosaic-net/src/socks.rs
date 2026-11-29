//! 로컬 SOCKS5 프록시 (RFC 1928 CONNECT, RFC 1929 사용자명 = 격리 키). 도메인은 출구에서 해석한다 (socks5h).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::client::Client;
use crate::NetError;

pub async fn serve(client: Arc<Client>, listener: TcpListener) {
    loop {
        let Ok((s, _)) = listener.accept().await else { continue };
        let c = client.clone();
        tokio::spawn(async move {
            let _ = handle(c, s).await;
        });
    }
}

async fn handle(client: Arc<Client>, mut s: TcpStream) -> Result<(), NetError> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        return Ok(());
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
        return Ok(());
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
        _ => return Ok(()),
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await?;
    let port = u16::from_be_bytes(p);
    if req[1] != 1 {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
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
