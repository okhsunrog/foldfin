//! Linux named TUN and Android/Linux owned FD adapters. No routes or DNS are changed.
#[cfg(target_os = "linux")]
use crate::packet::PacketDeviceFactory;
use crate::packet::{PacketDevice, PacketRecv, PacketSend};
#[cfg(target_os = "linux")]
use std::{ffi::CString, fs::OpenOptions, os::unix::fs::OpenOptionsExt};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsRawFd, OwnedFd},
    sync::Arc,
    task::{Context, Poll},
};
use tokio::io::unix::AsyncFd;

// Linux UAPI <linux/if_tun.h>. Older kernels and libc versions lack
// IFF_BACKPRESSURE. Enable it only when the running driver advertises it.
#[cfg(target_os = "linux")]
const IFF_BACKPRESSURE: libc::c_int = 0x0080;

#[cfg(target_os = "linux")]
fn tun_flags(features: libc::c_int) -> libc::c_short {
    (libc::IFF_TUN | libc::IFF_NO_PI | (features & IFF_BACKPRESSURE)) as libc::c_short
}

/// Query the interface in the current network namespace, without changing it.
#[cfg(target_os = "linux")]
pub fn check_mtu(name: &str, maximum: usize) -> io::Result<usize> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN name",
        ));
    }
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    // SAFETY: ifreq can be initialized to zero, leaving the name NUL terminated.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dest, source) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dest = source as libc::c_char;
    }
    // SAFETY: SIOCGIFMTU writes the MTU member on success, with a live socket and ifreq.
    let mtu = unsafe {
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFMTU as _, &mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        req.ifr_ifru.ifru_mtu as usize
    };
    if mtu > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TUN {name} MTU {mtu} exceeds transport maximum {maximum}"),
        ));
    }
    Ok(mtu)
}

pub struct Tun(Arc<AsyncFd<File>>);

impl Tun {
    /// Takes ownership of an already established raw-IP TUN FD, without packet-info headers.
    /// FD must be nonblocking. Duplicate an application-owned FD before passing it here.
    pub fn from_owned_fd(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: fd is live and F_GETFL requires no third argument.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN FD must be nonblocking",
            ));
        }
        Ok(Self(Arc::new(AsyncFd::new(File::from(fd))?)))
    }

    /// Attach to a prepared persistent TUN. Refuses implicit interface creation.
    #[cfg(target_os = "linux")]
    pub fn open(name: &str) -> io::Result<Self> {
        if name.is_empty() || name.len() >= libc::IFNAMSIZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN name",
            ));
        }
        let name =
            CString::new(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // SAFETY: name is NUL-terminated.
        if unsafe { libc::if_nametoindex(name.as_ptr()) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "prepare TUN interface before starting VPN",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")?;
        // SAFETY: zero is a valid initialization for Linux ifreq.
        let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dest, source) in req.ifr_name.iter_mut().zip(name.as_bytes()) {
            *dest = *source as libc::c_char;
        }
        let mut features: libc::c_int = 0;
        // SAFETY: the ioctl writes a single integer into a live local.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNGETFEATURES, &mut features) } < 0 {
            features = 0;
        }
        req.ifr_ifru.ifru_flags = tun_flags(features);
        // SAFETY: file and req are live for the ioctl.
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &req) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Self::from_owned_fd(file.into())
    }

    pub fn into_device(self) -> PacketDevice {
        PacketDevice::new(TunRecv(self.0.clone()), TunSend(self.0))
    }
}

struct TunRecv(Arc<AsyncFd<File>>);
struct TunSend(Arc<AsyncFd<File>>);

impl PacketRecv for TunRecv {
    fn poll_recv(&mut self, cx: &mut Context<'_>, buffer: &mut [u8]) -> Poll<io::Result<usize>> {
        loop {
            let mut ready = std::task::ready!(self.0.poll_read_ready(cx))?;
            match ready.try_io(|fd| fd.get_ref().read(buffer)) {
                Ok(result) => return Poll::Ready(result),
                Err(_) => continue,
            }
        }
    }
    fn try_recv(&mut self, buffer: &mut [u8]) -> io::Result<Option<usize>> {
        match self.0.get_ref().read(buffer) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl PacketSend for TunSend {
    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<io::Result<()>> {
        loop {
            let mut ready = std::task::ready!(self.0.poll_write_ready(cx))?;
            match ready.try_io(|fd| fd.get_ref().write(packet)) {
                Ok(Ok(n)) if n == packet.len() => return Poll::Ready(Ok(())),
                Ok(Ok(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial TUN packet write",
                    )));
                }
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_) => continue,
            }
        }
    }
}

/// Opens an existing interface for each exclusive static-peer server session.
#[cfg(target_os = "linux")]
pub struct NamedTun(pub String);

#[cfg(target_os = "linux")]
impl PacketDeviceFactory for NamedTun {
    fn open(&self) -> io::Result<PacketDevice> {
        Tun::open(&self.0).map(Tun::into_device)
    }
}

#[cfg(all(target_os = "linux", test))]
#[test]
fn tun_backpressure_is_capability_gated() {
    let base = libc::IFF_TUN | libc::IFF_NO_PI;
    assert_eq!(tun_flags(0) as i32, base);
    assert_eq!(tun_flags(0x7173) as i32, base);
    assert_eq!(tun_flags(0x71f3) as i32, base | IFF_BACKPRESSURE);
}

#[cfg(all(target_os = "linux", test))]
#[test]
fn reads_interface_mtu_and_rejects_a_lower_limit() {
    let mtu = check_mtu("lo", usize::MAX).unwrap();
    assert!(mtu > 0);
    assert_eq!(check_mtu("lo", mtu).unwrap(), mtu);
    assert_eq!(
        check_mtu("lo", mtu - 1).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}
