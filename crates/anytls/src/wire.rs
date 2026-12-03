use crate::padding::PaddingScheme;
use anyhow::{Result, ensure};
use kotoconn_protocol::{Endpoint, socks5_addr};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) fn password_hash(password: &str) -> [u8; 32] {
    Sha256::digest(password.as_bytes()).into()
}

pub(crate) async fn authenticate(
    io: &mut (impl AsyncRead + Unpin),
    password: &[u8; 32],
) -> Result<()> {
    let mut supplied = [0; 32];
    io.read_exact(&mut supplied).await?;
    ensure!(
        bool::from(password.ct_eq(&supplied)),
        "AnyTLS authentication failed"
    );

    let mut remaining = usize::from(io.read_u16().await?);
    let mut discard = [0u8; 1024];
    while remaining > 0 {
        let chunk = remaining.min(discard.len());
        io.read_exact(&mut discard[..chunk]).await?;
        remaining -= chunk;
    }
    Ok(())
}

pub(crate) async fn send_authentication(
    io: &mut (impl AsyncWrite + Unpin),
    password: &[u8; 32],
    padding: &PaddingScheme,
) -> Result<()> {
    let length = padding.authentication_padding();
    let mut bytes = Vec::with_capacity(34 + usize::from(length));
    bytes.extend_from_slice(password);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.resize(34 + usize::from(length), 0);
    io.write_all(&bytes).await?;
    io.flush().await?;
    Ok(())
}

pub(crate) fn address(target: &Endpoint) -> Result<Vec<u8>> {
    socks5_addr::encode_vec(target)
}

pub(crate) async fn read_target(io: &mut (impl AsyncRead + Unpin)) -> Result<Endpoint> {
    socks5_addr::read(io).await
}

pub(crate) async fn read_target_family(
    io: &mut (impl AsyncRead + Unpin),
    family: u8,
) -> Result<Endpoint> {
    socks5_addr::read_with_family(io, family).await
}
