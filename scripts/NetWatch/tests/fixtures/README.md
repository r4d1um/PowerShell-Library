# Fake network data

Made-up data for the NetWatch tests. Addresses come from the documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and `example.com` / `example.net`, so nothing
here points at a real network.

| File | What it is |
|---|---|
| `adapters-healthy.json` | Ethernet connected with an address from DHCP and a router; Wi-Fi not connected |
| `adapters-apipa.json` | Ethernet connected, but no DHCP answer: only a 169.254.x.x address and no router |
| `adapters-offline.json` | No adapter connected: Ethernet unplugged, Wi-Fi disabled |
| `adapters-dns-by-hand.json` | Ethernet connected, with two DNS servers set by hand |
| `hosts-clean` | The hosts file Windows ships (only comments) |
| `hosts-redirected` | A hosts file with localhost lines (ignored), one line sending two names to a foreign address and one blocking a name with 0.0.0.0 |

Adapter fields, in the shape `Get-NetAdapterInfo` returns them: `name`, `description`, `guid`,
`kind` (Ethernet, Wi-Fi, Other), `status` (Up, Disconnected, Disabled), `dhcp`, `ipv4`
(addresses), `gateways` (IPv4 default gateways), `staticDns` (DNS servers set by hand; empty
when they come from DHCP). The hosts files use CRLF line ends like on Windows.
