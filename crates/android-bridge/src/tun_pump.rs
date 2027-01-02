//! Bidirectional packet pump between an Android `VpnService` TUN file descriptor
//! and [`ExternalPacketEndpoint`].
//!
//! Uses a dedicated reader thread driven by `poll(2)` on both the TUN fd and a
//! self-pipe so shutdown is immediate and never leaks blocked descriptors.

#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::Arc;

use serde::Serialize;

#[derive(Debug, Default)]
pub struct TunnelCounters {
    pub rx_packets: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_packets: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub dropped_packets: AtomicU64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TunnelCountersSnapshot {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub dropped_packets: u64,
}

impl TunnelCounters {
    pub fn snapshot(&self) -> TunnelCountersSnapshot {
        TunnelCountersSnapshot {
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
        }
    }
}

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::thread::JoinHandle;

    use fuckipv6_client::packet_io::ExternalPacketEndpoint;
    use tokio::runtime::Handle;

    pub struct TunPump {
        stopped: Arc<AtomicBool>,
        wake_write: OwnedFd,
        endpoint: ExternalPacketEndpoint,
        reader_thread: Option<JoinHandle<()>>,
        writer_thread: Option<JoinHandle<()>>,
        tun_fd: Option<Arc<OwnedFd>>,
    }

    impl TunPump {
        /// Takes ownership of `raw_tun_fd` (e.g. from Android `ParcelFileDescriptor.detachFd()`).
        /// On error, closes `raw_tun_fd` before returning so no descriptor leaks.
        pub fn start(
            raw_tun_fd: RawFd,
            mtu: u16,
            endpoint: ExternalPacketEndpoint,
            counters: Arc<TunnelCounters>,
            runtime: Handle,
        ) -> io::Result<Self> {
            if raw_tun_fd < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUN file descriptor must be non-negative",
                ));
            }
            // SAFETY: caller transfers exclusive ownership of the detached fd.
            let tun_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_tun_fd) });

            let mut pipe_fds = [-1 as RawFd; 2];
            if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: pipe(2) succeeded and returned two freshly owned fds.
            let wake_read = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
            let wake_write = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
            set_cloexec(wake_read.as_raw_fd());
            set_cloexec(wake_write.as_raw_fd());
            set_nonblocking(wake_read.as_raw_fd());

            let stopped = Arc::new(AtomicBool::new(false));
            let reader_stopped = stopped.clone();
            let reader_fd = tun_fd.clone();
            let reader_endpoint = endpoint.clone();
            let reader_counters = counters.clone();
            let reader_runtime = runtime.clone();
            let buf_cap = usize::from(mtu).max(2048) + 64;

            let reader_thread = std::thread::Builder::new()
                .name("fv6-tun-rx".to_owned())
                .spawn(move || {
                    let mut buf = vec![0u8; buf_cap];
                    let mut pfds = [
                        libc::pollfd {
                            fd: reader_fd.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: wake_read.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    while !reader_stopped.load(Ordering::Acquire) {
                        pfds[0].revents = 0;
                        pfds[1].revents = 0;
                        let ready = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                        if ready < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            break;
                        }
                        if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                            break;
                        }
                        if (pfds[0].revents & (libc::POLLERR | libc::POLLNVAL | libc::POLLHUP)) != 0
                        {
                            break;
                        }
                        if (pfds[0].revents & libc::POLLIN) == 0 {
                            continue;
                        }
                        let read_len = unsafe {
                            libc::read(
                                reader_fd.as_raw_fd(),
                                buf.as_mut_ptr().cast::<libc::c_void>(),
                                buf.len(),
                            )
                        };
                        if read_len < 0 {
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted
                                || err.kind() == io::ErrorKind::WouldBlock
                            {
                                continue;
                            }
                            break;
                        }
                        if read_len == 0 {
                            break;
                        }
                        let packet = &buf[..read_len as usize];
                        if !is_valid_ip_packet(packet, mtu) {
                            reader_counters
                                .dropped_packets
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        match reader_endpoint.try_send(packet) {
                            Ok(()) => {
                                reader_counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                                reader_counters
                                    .rx_bytes
                                    .fetch_add(packet.len() as u64, Ordering::Relaxed);
                            }
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                // Wait briefly on backpressure rather than dropping burst traffic.
                                let sent = reader_runtime.block_on(async {
                                    tokio::time::timeout(
                                        std::time::Duration::from_millis(50),
                                        reader_endpoint.send(packet),
                                    )
                                    .await
                                });
                                match sent {
                                    Ok(Ok(())) => {
                                        reader_counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                                        reader_counters
                                            .rx_bytes
                                            .fetch_add(packet.len() as u64, Ordering::Relaxed);
                                    }
                                    Ok(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => break,
                                    _ => {
                                        reader_counters
                                            .dropped_packets
                                            .fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => break,
                            Err(_) => {
                                reader_counters
                                    .dropped_packets
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    reader_endpoint.close();
                })?;

            let writer_stopped = stopped.clone();
            let writer_fd = tun_fd.clone();
            let writer_endpoint = endpoint.clone();
            let writer_counters = counters;
            let writer_runtime = runtime.clone();

            // Run blocking TUN writes on a dedicated OS thread (mirroring
            // `reader_thread`) so `libc::write` never stalls Tokio worker threads
            // and retries EAGAIN via `poll(POLLOUT)` instead of silently dropping.
            let writer_thread = std::thread::Builder::new()
                .name("fv6-tun-tx".to_owned())
                .spawn(move || {
                    while !writer_stopped.load(Ordering::Acquire) {
                        let packet = match writer_runtime.block_on(writer_endpoint.recv()) {
                            Ok(packet) => packet,
                            Err(_) => break,
                        };
                        if writer_stopped.load(Ordering::Acquire) {
                            break;
                        }
                        let fd = writer_fd.as_raw_fd();
                        loop {
                            let written = unsafe {
                                libc::write(
                                    fd,
                                    packet.as_ptr().cast::<libc::c_void>(),
                                    packet.len(),
                                )
                            };
                            if written >= 0 {
                                writer_counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                                writer_counters
                                    .tx_bytes
                                    .fetch_add(written as u64, Ordering::Relaxed);
                                break;
                            }
                            let err = io::Error::last_os_error();
                            if err.kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            if err.kind() == io::ErrorKind::WouldBlock {
                                if writer_stopped.load(Ordering::Acquire) {
                                    return;
                                }
                                let mut pfd = libc::pollfd {
                                    fd,
                                    events: libc::POLLOUT,
                                    revents: 0,
                                };
                                let _ = unsafe { libc::poll(&mut pfd, 1, 50) };
                                continue;
                            }
                            return;
                        }
                    }
                })?;

            Ok(Self {
                stopped,
                wake_write,
                endpoint,
                reader_thread: Some(reader_thread),
                writer_thread: Some(writer_thread),
                tun_fd: Some(tun_fd),
            })
        }

        pub fn signal_stop(&self) {
            if !self.stopped.swap(true, Ordering::SeqCst) {
                self.endpoint.close();
                let byte = [1u8; 1];
                let _ = unsafe {
                    libc::write(
                        self.wake_write.as_raw_fd(),
                        byte.as_ptr().cast::<libc::c_void>(),
                        1,
                    )
                };
            }
        }

        pub async fn stop(mut self) {
            self.signal_stop();
            if let Some(handle) = self.writer_thread.take() {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = handle.join();
                })
                .await;
            }
            if let Some(handle) = self.reader_thread.take() {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = handle.join();
                })
                .await;
            }
            // Drop last Arc<OwnedFd> cleanly after both reader and writer exit.
            self.tun_fd.take();
        }
    }

    impl Drop for TunPump {
        fn drop(&mut self) {
            self.signal_stop();
            if let Some(handle) = self.writer_thread.take() {
                let _ = handle.join();
            }
            if let Some(handle) = self.reader_thread.take() {
                let _ = handle.join();
            }
            self.tun_fd.take();
        }
    }

    fn set_cloexec(fd: RawFd) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }

    fn set_nonblocking(fd: RawFd) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
        }
    }

    fn is_valid_ip_packet(packet: &[u8], mtu: u16) -> bool {
        if packet.is_empty() || packet.len() > usize::from(mtu) {
            return false;
        }
        match packet[0] >> 4 {
            4 if packet.len() >= 20 => {
                let ihl = usize::from(packet[0] & 0x0f) * 4;
                let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
                ihl >= 20 && ihl <= packet.len() && total_len == packet.len()
            }
            6 if packet.len() >= 40 => {
                let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
                payload_len + 40 == packet.len()
            }
            _ => false,
        }
    }
}

#[cfg(unix)]
pub use unix_impl::TunPump;
