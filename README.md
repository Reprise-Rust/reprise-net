# reprise-net

QUIC transport, ed25519 peer identity, and a typed request/response protocol
(bincode `Packet` envelope with command discriminants + layout fingerprints).

Workspace:
- `reprise-net` — the transport + protocol.
- `reprise-net-derive` — the `Command`/`Layout`/`command_set!` proc-macros.
