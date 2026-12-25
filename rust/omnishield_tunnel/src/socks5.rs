use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Opens a TCP connection to the local OmniShield SOCKS5 proxy and issues a
/// no-auth RFC 1928 CONNECT request for `target` (IPv4 or IPv6).
pub async fn connect_socks5(proxy_addr: SocketAddr, target: SocketAddr) -> io::Result<TcpStream> {
    let mut stream = timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 proxy connect timeout"))??;
    let _ = stream.set_nodelay(true);

    // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
    timeout(HANDSHAKE_TIMEOUT, async {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greet_reply = [0u8; 2];
        stream.read_exact(&mut greet_reply).await?;
        if greet_reply[0] != 0x05 || greet_reply[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 no-auth rejected",
            ));
        }

        // CONNECT request with IPv4 (0x01) or IPv6 (0x04) address literal
        let mut req = Vec::with_capacity(22);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        match target {
            SocketAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.ip().octets());
                req.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.ip().octets());
                req.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        stream.write_all(&req).await?;

        let mut reply_head = [0u8; 4];
        stream.read_exact(&mut reply_head).await?;
        if reply_head[0] != 0x05 || reply_head[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("SOCKS5 CONNECT failed (rep={})", reply_head[1]),
            ));
        }

        // Consume bound address matching ATYP
        match reply_head[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream.read_exact(&mut len_buf).await?;
                let mut skip = vec![0u8; len_buf[0] as usize + 2];
                stream.read_exact(&mut skip).await?;
            }
            atyp => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unknown SOCKS5 ATYP: {atyp}"),
                ));
            }
        }

        Ok(stream)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timeout"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn socks5_connect_ipv4_and_relay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut g = [0u8; 3];
            sock.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut req = [0u8; 10];
            sock.read_exact(&mut req).await.unwrap();
            assert_eq!(req[0..4], [0x05, 0x01, 0x00, 0x01]);
            assert_eq!(req[4..8], [93, 184, 216, 34]);
            assert_eq!(u16::from_be_bytes([req[8], req[9]]), 443);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut msg = [0u8; 4];
            sock.read_exact(&mut msg).await.unwrap();
            sock.write_all(&msg).await.unwrap();
        });

        let target: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let mut client = connect_socks5(proxy_addr, target).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ping");
        server.await.unwrap();
    }
}
