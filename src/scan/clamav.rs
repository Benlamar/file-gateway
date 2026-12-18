//! clamd client (TCP). INSTREAM sends the file as length-prefixed chunks and
//! a zero-length end chunk; the reply is "stream: OK",
//! "stream: <Signature> FOUND" or "... ERROR".

use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const CHUNK: usize = 64 * 1024;
const MAX_REPLY: usize = 64 * 1024;

async fn read_reply(stream: &mut TcpStream) -> anyhow::Result<String> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1024];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&byte[..n]);
        if buf.contains(&0) || buf.len() > MAX_REPLY {
            break;
        }
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Ok(String::from_utf8_lossy(&buf[..end]).trim().to_string())
}

async fn command(addr: &str, cmd: &str, limit: Duration) -> anyhow::Result<String> {
    timeout(limit, async {
        let mut s = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connect {addr}"))?;
        s.write_all(format!("z{cmd}\0").as_bytes()).await?;
        read_reply(&mut s).await
    })
    .await
    .map_err(|_| anyhow!("clamd {cmd} timed out"))?
}

pub async fn ping(addr: &str) -> anyhow::Result<()> {
    let r = command(addr, "PING", Duration::from_secs(5)).await?;
    if r != "PONG" {
        bail!("unexpected reply {r:?}");
    }
    Ok(())
}

/// Version line, e.g. "ClamAV 1.4.1/27850/Thu Dec 10 08:21:03 2026" (engine/signatures/date).
pub async fn version(addr: &str) -> anyhow::Result<String> {
    command(addr, "VERSION", Duration::from_secs(5)).await
}

/// Ok(None) = clean, Ok(Some(signature)) = infected, Err = could not scan.
pub async fn scan(addr: &str, data: &[u8], limit: Duration) -> anyhow::Result<Option<String>> {
    timeout(limit, async {
        let mut s = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connect {addr}"))?;
        s.write_all(b"zINSTREAM\0").await?;
        for chunk in data.chunks(CHUNK) {
            s.write_all(&(chunk.len() as u32).to_be_bytes()).await?;
            s.write_all(chunk).await?;
        }
        s.write_all(&0u32.to_be_bytes()).await?;
        s.flush().await?;
        let reply = read_reply(&mut s).await?;
        parse_reply(&reply)
    })
    .await
    .map_err(|_| anyhow!("clamd scan timed out after {}s", limit.as_secs()))?
}

fn parse_reply(reply: &str) -> anyhow::Result<Option<String>> {
    let msg = reply.strip_prefix("stream:").unwrap_or(reply).trim();
    if msg == "OK" {
        Ok(None)
    } else if let Some(sig) = msg.strip_suffix(" FOUND") {
        Ok(Some(sig.trim().to_string()))
    } else if msg.is_empty() {
        bail!("clamd closed the connection without a reply")
    } else {
        bail!("clamd: {msg}")
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use tokio::net::TcpListener;

    pub const EICAR: &[u8] =
        br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// A fake clamd that speaks the protocol and flags the EICAR string.
    pub async fn fake_clamd() -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut cmd = Vec::new();
                    let mut b = [0u8; 1];
                    while s.read_exact(&mut b).await.is_ok() && b[0] != 0 {
                        cmd.push(b[0]);
                    }
                    match cmd.as_slice() {
                        b"zPING" => {
                            let _ = s.write_all(b"PONG\0").await;
                        }
                        b"zVERSION" => {
                            let _ = s.write_all(b"ClamAV 1.4.1/27000/Thu Dec 10 2026\0").await;
                        }
                        b"zINSTREAM" => {
                            let mut body = Vec::new();
                            loop {
                                let mut len = [0u8; 4];
                                if s.read_exact(&mut len).await.is_err() {
                                    break;
                                }
                                let n = u32::from_be_bytes(len) as usize;
                                if n == 0 {
                                    break;
                                }
                                let mut chunk = vec![0u8; n];
                                if s.read_exact(&mut chunk).await.is_err() {
                                    break;
                                }
                                body.extend(chunk);
                            }
                            let infected = body.windows(EICAR.len()).any(|w| w == EICAR);
                            let reply: &[u8] = if infected {
                                b"stream: Win.Test.EICAR_HDB-1 FOUND\0"
                            } else {
                                b"stream: OK\0"
                            };
                            let _ = s.write_all(reply).await;
                        }
                        _ => {}
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn scans_and_pings() {
        let addr = fake_clamd().await;
        ping(&addr).await.unwrap();
        assert!(version(&addr).await.unwrap().starts_with("ClamAV"));
        let big_clean = vec![b'a'; 300 * 1024];
        assert_eq!(
            scan(&addr, &big_clean, Duration::from_secs(5))
                .await
                .unwrap(),
            None
        );
        let mut infected = b"%PDF-1.4 ".to_vec();
        infected.extend_from_slice(EICAR);
        assert_eq!(
            scan(&addr, &infected, Duration::from_secs(5))
                .await
                .unwrap()
                .as_deref(),
            Some("Win.Test.EICAR_HDB-1")
        );
        assert!(
            scan("127.0.0.1:1", b"x", Duration::from_secs(2))
                .await
                .is_err()
        );
    }

    #[test]
    fn parses_errors() {
        assert!(parse_reply("INSTREAM size limit exceeded. ERROR").is_err());
        assert!(parse_reply("").is_err());
    }
}
