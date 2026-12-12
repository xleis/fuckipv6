use super::PacketDevice;
use anyhow::Result;
use futures::future::BoxFuture;
use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

#[derive(Clone, Copy)]
enum Direction {
    ToKernel = 0,
    FromKernel = 1,
}

struct Queues {
    packets: [VecDeque<Vec<u8>>; 2],
    closed: bool,
}

struct SharedDevice {
    name: String,
    mtu: u16,
    capacity: usize,
    queues: Mutex<Queues>,
    changed: watch::Sender<()>,
}

impl SharedDevice {
    fn close(&self) {
        let mut queues = self.queues.lock().expect("packet queues poisoned");
        queues.closed = true;
        for queue in &mut queues.packets {
            queue.clear();
        }
        self.changed.send_replace(());
    }

    fn try_send(&self, direction: Direction, packet: &[u8]) -> io::Result<()> {
        validate_packet(packet, self.mtu)?;
        let mut queues = self.queues.lock().expect("packet queues poisoned");
        if queues.closed {
            return Err(ErrorKind::BrokenPipe.into());
        }
        let queue = &mut queues.packets[direction as usize];
        if queue.len() == self.capacity {
            return Err(ErrorKind::WouldBlock.into());
        }
        // Copy only after admission: cancellation while waiting retains the
        // caller's bytes and never allocates another queued packet.
        queue.push_back(packet.to_vec());
        self.changed.send_replace(());
        Ok(())
    }

    async fn send(&self, direction: Direction, packet: &[u8]) -> io::Result<()> {
        let mut changed = self.changed.subscribe();
        loop {
            match self.try_send(direction, packet) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    let _ = changed.changed().await;
                }
                result => return result,
            }
        }
    }

    fn try_recv(&self, direction: Direction) -> io::Result<Vec<u8>> {
        let mut queues = self.queues.lock().expect("packet queues poisoned");
        if queues.closed {
            return Err(ErrorKind::BrokenPipe.into());
        }
        let packet = queues.packets[direction as usize]
            .pop_front()
            .ok_or(ErrorKind::WouldBlock)?;
        self.changed.send_replace(());
        Ok(packet)
    }

    async fn recv(&self, direction: Direction) -> io::Result<Vec<u8>> {
        // Subscribe before checking the queue, so a concurrent state change
        // between the check and await cannot be lost.
        let mut changed = self.changed.subscribe();
        loop {
            match self.try_recv(direction) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    let _ = changed.changed().await;
                }
                result => return result,
            }
        }
    }
}

// Each side has its own lifetime shared by its clones. Dropping the final
// handle on either side closes both directions without spawning cleanup work.
struct SideLifetime(Arc<SharedDevice>);

impl Drop for SideLifetime {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Rust-facing half of an externally managed VPN session. Each direction holds
/// at most `capacity` owned packets of at most `mtu` bytes (plus active callers).
/// No Ethernet, utun family header, or host-specific metadata crosses this API.
///
/// Close is idempotent, discards queued packets, wakes every waiter with
/// `BrokenPipe`, and affects all clones. Dropping the last handle on either
/// side also closes. A closed pair cannot reopen: the host creates a fresh pair
/// and explicitly replaces the runtime device after restoring its VPN session.
#[derive(Clone)]
pub struct ExternalPacketDevice {
    lifetime: Arc<SideLifetime>,
}

/// Host-facing adapter for both NEPacketTunnelFlow and VpnService. `send`
/// feeds Rust; `recv` takes packets Rust wrote back toward the operating system.
/// The host must keep draining output while active. Without runtime-owned I/O
/// cancellation, close this endpoint before awaiting shutdown. EmbeddedNodeRuntime
/// cancels blocked I/O and closes the device itself. An invalid OS VPN session
/// must always close its endpoint.
#[derive(Clone)]
pub struct ExternalPacketEndpoint {
    lifetime: Arc<SideLifetime>,
}

impl ExternalPacketDevice {
    /// Dual-stack MTUs must be at least 1280. Capacity is per direction and
    /// must be nonzero. Construction never opens a device or modifies routes.
    pub fn new(
        name: impl Into<String>,
        mtu: u16,
        capacity: usize,
    ) -> io::Result<(Self, ExternalPacketEndpoint)> {
        let name = name.into();
        if name.trim().is_empty() || mtu < 1280 || capacity == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "packet device requires a name, MTU >= 1280 and nonzero capacity",
            ));
        }
        let shared = Arc::new(SharedDevice {
            name,
            mtu,
            capacity,
            queues: Mutex::new(Queues {
                packets: Default::default(),
                closed: false,
            }),
            changed: watch::channel(()).0,
        });
        Ok((
            Self {
                lifetime: Arc::new(SideLifetime(shared.clone())),
            },
            ExternalPacketEndpoint {
                lifetime: Arc::new(SideLifetime(shared)),
            },
        ))
    }
}

impl ExternalPacketEndpoint {
    /// Copy a whole packet after capacity becomes available. Dropping this
    /// future before completion sends nothing and leaves the caller's bytes
    /// untouched. No lock is held across an await, and no worker is spawned.
    pub async fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.lifetime.0.send(Direction::ToKernel, packet).await
    }

    /// Nonblocking admission, returning WouldBlock without copying when full.
    pub fn try_send(&self, packet: &[u8]) -> io::Result<()> {
        self.lifetime.0.try_send(Direction::ToKernel, packet)
    }

    /// Transfer ownership of one output packet to the host. Cancellation while
    /// waiting consumes nothing. Concurrent receivers compete for whole packets.
    pub async fn recv(&self) -> io::Result<Vec<u8>> {
        self.lifetime.0.recv(Direction::FromKernel).await
    }

    pub fn try_recv(&self) -> io::Result<Vec<u8>> {
        self.lifetime.0.try_recv(Direction::FromKernel)
    }

    pub fn close(&self) {
        self.lifetime.0.close();
    }
}

impl PacketDevice for ExternalPacketDevice {
    fn name(&self) -> &str {
        &self.lifetime.0.name
    }

    fn mtu(&self) -> u16 {
        self.lifetime.0.mtu
    }

    fn clone_box(&self) -> Box<dyn PacketDevice> {
        Box::new(self.clone())
    }

    /// Every receive buffer must hold the configured MTU. Reject a small buffer
    /// before dequeuing anything; packets are never truncated or lost on error.
    fn read<'a>(&'a mut self, buffer: &'a mut [u8]) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            let lengths = self.read_batch(&mut [buffer]).await?;
            Ok(lengths[0])
        })
    }

    fn read_batch<'a>(
        &'a mut self,
        buffers: &'a mut [&mut [u8]],
    ) -> BoxFuture<'a, Result<Vec<usize>>> {
        Box::pin(async move {
            if buffers
                .iter()
                .any(|buffer| buffer.len() < self.mtu().into())
            {
                return Err(
                    io::Error::new(ErrorKind::InvalidInput, "buffer smaller than MTU").into(),
                );
            }
            let Some((first, rest)) = buffers.split_first_mut() else {
                return Ok(Vec::new());
            };
            let shared = &self.lifetime.0;
            let packet = shared.recv(Direction::ToKernel).await?;
            first[..packet.len()].copy_from_slice(&packet);
            let mut lengths = vec![packet.len()];
            for buffer in rest {
                // A close after the first packet returns the successful prefix.
                match shared.try_recv(Direction::ToKernel) {
                    Ok(packet) => {
                        buffer[..packet.len()].copy_from_slice(&packet);
                        lengths.push(packet.len());
                    }
                    Err(_) => break,
                }
            }
            Ok(lengths)
        })
    }

    fn write<'a>(&'a mut self, packet: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.lifetime.0.send(Direction::FromKernel, packet).await?;
            Ok(())
        })
    }

    fn close(&mut self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.lifetime.0.close();
            Ok(())
        })
    }
}

fn validate_packet(packet: &[u8], mtu: u16) -> io::Result<()> {
    if packet.len() > usize::from(mtu) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "packet exceeds MTU",
        ));
    }
    let valid = match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            header_len >= 20
                && header_len <= packet.len()
                && usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len()
        }
        Some(6) if packet.len() >= 40 => {
            usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40 == packet.len()
        }
        _ => false,
    };
    if !valid {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid raw IPv4/IPv6 packet length or header",
        ));
    }
    Ok(())
}
