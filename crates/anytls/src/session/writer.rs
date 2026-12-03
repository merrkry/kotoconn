use super::{CONTROL_QUEUE, MAX_WRITE_BATCH, WRITE_BATCH, Write};
use crate::{
    frame::{self, Command},
    padding::{self, PaddingScheme},
};
use anyhow::{Result, ensure};
use bytes::{Bytes, BytesMut};
use std::io::IoSlice;
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot, watch},
};

/// Like the reference, shaping ends for good at the first packet past `stop`,
/// even if a later padding update raises it.
pub(super) async fn write<W: AsyncWrite + Unpin>(
    mut writer: W,
    mut control: mpsc::Receiver<Write>,
    mut pending: mpsc::Receiver<Write>,
    mut shaping: Option<watch::Receiver<PaddingScheme>>,
) -> Result<()> {
    let mut packet = 1u32;
    let mut batch = Vec::with_capacity(MAX_WRITE_BATCH);
    let mut data_buf = Vec::with_capacity(WRITE_BATCH);
    let mut flushed = Vec::new();
    let mut headers = Vec::with_capacity(WRITE_BATCH);
    let mut control_closed = false;
    let mut pending_closed = false;
    loop {
        batch.clear();
        data_buf.clear();

        // Pull stream data/FINs first so continuous control traffic cannot starve them.
        if !pending_closed {
            while data_buf.len() < WRITE_BATCH {
                match pending.try_recv() {
                    Ok(item) => data_buf.push(item),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        pending_closed = true;
                        break;
                    }
                }
            }
        }
        // Drain control frames after freezing `data_buf` and place them ahead of
        // `data_buf` so any `SynAck` queued before a stream's `Push` goes out first.
        if !control_closed {
            while batch.len() < CONTROL_QUEUE {
                match control.try_recv() {
                    Ok(item) => batch.push(item),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        control_closed = true;
                        break;
                    }
                }
            }
        }

        if batch.is_empty() && data_buf.is_empty() {
            if control_closed && pending_closed {
                return Ok(());
            }
            tokio::select! {
                item = control.recv(), if !control_closed => match item {
                    Some(item) => batch.push(item),
                    None => {
                        control_closed = true;
                        continue;
                    }
                },
                item = pending.recv(), if !pending_closed => match item {
                    Some(item) => data_buf.push(item),
                    None => {
                        pending_closed = true;
                        continue;
                    }
                },
            }
            if !pending_closed {
                while data_buf.len() < WRITE_BATCH {
                    match pending.try_recv() {
                        Ok(item) => data_buf.push(item),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            pending_closed = true;
                            break;
                        }
                    }
                }
            }
            if !control_closed {
                while batch.len() < CONTROL_QUEUE {
                    match control.try_recv() {
                        Ok(item) => batch.push(item),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            control_closed = true;
                            break;
                        }
                    }
                }
            }
        }

        batch.append(&mut data_buf);

        let scheme = shaping.as_ref().map(|shaping| shaping.borrow().clone());
        let scheme = scheme.filter(|scheme| scheme.applies(packet));
        if scheme.is_none() {
            shaping = None;
        }
        flushed.clear();
        tokio::time::timeout(crate::WRITE_TIMEOUT, async {
            match &scheme {
                Some(scheme) => {
                    write_shaped(&mut writer, &mut batch, &mut flushed, scheme, &mut packet).await?
                }
                None => write_batch(&mut writer, &mut batch, &mut headers, &mut flushed).await?,
            }
            writer.flush().await?;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        for complete in flushed.drain(..) {
            let _ = complete.send(());
        }
    }
}

/// Shaped packets are written one at a time, as the reference counts them.
async fn write_shaped<W: AsyncWrite + Unpin>(
    writer: &mut W,
    batch: &mut Vec<Write>,
    flushed: &mut Vec<oneshot::Sender<()>>,
    scheme: &PaddingScheme,
    packet: &mut u32,
) -> Result<()> {
    for write in batch.drain(..) {
        if let Write::Flushed(complete) = write {
            flushed.push(complete);
            continue;
        }
        let payload = encode(&write);
        if scheme.applies(*packet) {
            padding::write_packet(writer, &payload, scheme, *packet).await?;
        } else {
            writer.write_all(&payload).await?;
        }
        *packet = packet.saturating_add(1);
    }
    Ok(())
}

fn encode(write: &Write) -> Bytes {
    match write {
        Write::Push { sid, data } => {
            let mut bytes = BytesMut::with_capacity(frame::HEADER + data.len());
            bytes.extend_from_slice(&frame::header(Command::Push, sid.get(), data.len()));
            bytes.extend_from_slice(data);
            bytes.freeze()
        }
        Write::Control(bytes) => bytes.clone(),
        // SAFETY: Callers separate flush barriers before encoding.
        Write::Flushed(_) => unreachable!("flush barriers carry no frame"),
    }
}

/// TLS encrypts the vectored slices into full records without an extra copy.
async fn write_batch<W: AsyncWrite + Unpin>(
    writer: &mut W,
    batch: &mut Vec<Write>,
    headers: &mut Vec<[u8; frame::HEADER]>,
    flushed: &mut Vec<oneshot::Sender<()>>,
) -> Result<()> {
    headers.clear();
    for write in batch.iter() {
        if let Write::Push { sid, data } = write {
            headers.push(frame::header(Command::Push, sid.get(), data.len()));
        }
    }

    let mut slices = [IoSlice::new(&[]); MAX_WRITE_BATCH * 2];
    let mut slice_count = 0;
    let mut header_iter = headers.iter();
    for write in batch.iter() {
        match write {
            Write::Push { data, .. } => {
                #[expect(
                    clippy::expect_used,
                    reason = "the loop above stored one header per Push in order"
                )]
                let header = header_iter.next().expect("PSH header");
                slices[slice_count] = IoSlice::new(header);
                slices[slice_count + 1] = IoSlice::new(data);
                slice_count += 2;
            }
            Write::Control(bytes) => {
                slices[slice_count] = IoSlice::new(bytes);
                slice_count += 1;
            }
            Write::Flushed(_) => {}
        }
    }

    let mut remaining = &mut slices[..slice_count];
    while !remaining.is_empty() {
        let written = writer.write_vectored(remaining).await?;
        ensure!(written > 0, "AnyTLS transport closed");
        IoSlice::advance_slices(&mut remaining, written);
    }

    for write in batch.drain(..) {
        if let Write::Flushed(complete) = write {
            flushed.push(complete);
        }
    }
    Ok(())
}
