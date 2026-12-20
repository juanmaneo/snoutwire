# snoutwire-nic-hal

Endpoint traits, bounded in-memory ports, and the Linux/FreeBSD OS adapters.
All platform-specific operations—including TUN setup, host information, CPU
sibling discovery, resolver registration, and privilege restrictions—are kept
behind this crate. The rules for endpoint calls and errors are in
[doc/nic-hal.md](../../doc/nic-hal.md).

**API.** Errors are plain `std::io::Error` values; the crate defines no error
type.

- `DatagramEndpoint: Send`: `receive(&mut self, bytes: &mut [u8])` returns the
  datagram length; `send(&mut self, bytes: &[u8])` sends one.
- `AddressedEndpoint: Send`: `receive_from(&mut self, bytes: &mut [u8])` also
  returns the sender's `SocketAddr`; `send_to(&mut self, bytes: &[u8], peer:
  SocketAddr)`.
- `MemoryPort`: `pair(capacity)` returns two cross-connected ports, each
  receiving what the other sends; `handle()` returns a `MemoryHandle`.
- `MemoryHandle`: `inject`, `drain` and `rx_pending`.
- `TunEndpoint`, `UdpEndpoint` and `UdpMesh`: native OS-backed endpoints.
- `host_name`, CPU topology discovery, resolver registration, and runtime privilege
  restrictions: platform adapters used by the binary and CPU-placement crate.

FreeBSD's TUN/UDP adapters are available, and CPU placement uses a conservative
fallback that treats each usable logical CPU as a separate candidate. The easy
VPN remains Linux-only until its worker can be confined while preserving
required libp2p networking.
