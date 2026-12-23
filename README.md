<p align="center">
  <a href="https://github.com/Digital-Network-7"><img src="https://raw.githubusercontent.com/Digital-Network-7/.github/main/profile/assets/DN7.svg" alt="DN7" width="72" height="72"></a>
</p>
<h1 align="center">DN7 Relay</h1>
<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

The data plane for DN7. Each relay is a replaceable node that will connect clients to their servers and keep active session state in memory.

> We are planning the first release. No runnable build is available yet.

## Planned features

- Register with DN7 Server and report availability, load, and transfer usage.
- Validate session grants and relay SSH terminal data, SFTP transfers, and live metrics.
- Apply account bandwidth limits and traffic priorities while keeping interactive sessions responsive.

## Replacing a relay

A draining node stops accepting new sessions while existing ones finish. A sudden failure can interrupt an active connection. The client can request a new relay because saved hosts and credentials remain with DN7 Server.

## Related projects

[DN7 Server](https://github.com/Digital-Network-7/DN7-Server) · [DN7 Web App](https://github.com/Digital-Network-7/DN7-WebApp) · [DN7 Mini App](https://github.com/Digital-Network-7/DN7-MiniApp)

[All DN7 projects](https://github.com/Digital-Network-7) · [Questions and suggestions](https://github.com/Digital-Network-7/DN7-Relay/issues)
