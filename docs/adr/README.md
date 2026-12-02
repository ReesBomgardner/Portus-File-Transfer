# Architecture decision records

| ADR | Decision |
|---|---|
| [0001](0001-transport-tls-1.3.md) | Transport security is TLS 1.3, and only TLS 1.3 |
| [0002](0002-identity-keys-only.md) | Identity is keys only: a pinned server key and Ed25519 device keys |
| [0003](0003-authorization-per-user-shares.md) | Authorization is per device, by share, deny by default |
| [0004](0004-daemon.md) | The server as a daemon: one configuration file, a recorded stop, two checks |
| [0005](0005-docker-image.md) | The container image: a two-module runtime, no shell, not root |
| [0006](0006-windows.md) | The server and clients on Windows |
| [0007](0007-packaging.md) | Packages with their own Java |
| [0008](0008-protocol-versions.md) | A release speaks the current protocol version and the one before |

Each record says what was decided, the options rejected where there were any, and how the
result can be checked. Threat IDs refer to [../threat-model.md](../threat-model.md).
