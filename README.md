# smb-share
SMB client library for placing and managing files on network shares.

## Discovery

`smb_share::discovery` finds SMB servers on the local network, by mDNS (`_smb._tcp.local`) and by WS-Discovery, which Windows uses.

The crate opens no socket for this. The caller opens the UDP sockets as `SocketKind` describes, implements `DiscoverySocket` for them, and passes them to `Discovery::run`. Computer names from WS-Discovery need one HTTP POST per server, which the caller makes through `MetadataFetch`; without it those servers are reported by address.

```rust,ignore
let mut options = DiscoveryOptions::new(sixteen_random_bytes);
options.metadata = Some(Arc::new(http));
let mut discovery = Discovery::run(vec![(SocketKind::MdnsV4, mdns), (SocketKind::WsDiscoveryV4, wsd)], options);
while let Some(found) = discovery.next().await {
    // A later `Found` with the same `id` replaces the earlier one.
}
```

There is no timer: the caller decides how long to listen, and may call `resend` to ask again. Any machine on the network can answer, so treat what is found as a suggestion and not as proof of who a server is.
