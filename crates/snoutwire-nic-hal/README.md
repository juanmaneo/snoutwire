# snoutwire-nic-hal

The datagram endpoint traits the tunnel polls, plus bounded in-memory ports for
tests. The rules for every call and error are in
[doc/nic-hal.md](../../doc/nic-hal.md#datagram-endpoints-and-memory-ports);
the OS implementations are in `snoutwire-nic-drivers`.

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
