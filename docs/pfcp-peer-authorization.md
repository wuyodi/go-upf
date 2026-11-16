# PFCP association source authorization

An Association Setup Request must not replace another peer's association just
because it claims the same Node ID. The UPF checks the request source before
resetting the association or deleting any of its sessions.

When `pfcp.trustedPeers` is absent or empty, the UPF learns the source IP of the
first accepted association for each Node ID. Until that association is released,
reassociation for that Node ID must come from the same IP and IPv6 scope zone.
The source UDP port may change. New Node IDs can still establish associations.
An unauthorized replacement receives a PFCP Association Setup Response with
Cause 64 (Request rejected), leaving the existing association and sessions intact.

For deployments with known peers, configure explicit Node ID/source bindings in
the UPF configuration. A nonempty map restricts **both initial association and
reassociation** to its listed pairs. Node IDs are matched as stored by the UPF;
use the same Node ID spelling configured on the SMF. Addresses must be IP
literals, not DNS names or CIDR ranges.

```yaml
pfcp:
  addr: 127.0.0.8
  nodeID: 127.0.0.8
  retransTimeout: 1s
  maxRetrans: 3
  trustedPeers:
    smf.example.net:
      - 192.0.2.10
      - 192.0.2.11
    "192.0.2.20":
      - 192.0.2.21
```

Multiple source addresses for one Node ID explicitly authorize reassociation
from a standby PFCP entity. A Node ID does not have to equal the source IP.
For link-local IPv6, include the ingress scope zone, e.g. `fe80::1%eth0`.
Configuration is loaded at startup; existing peers are not authorized to change
this policy through PFCP. Plan configuration changes and restarts through the
normal deployment process.

Authorized reassociation still replaces the old association and clears its
sessions when no PFCP Session Retention Information is requested, independently
of the Recovery Time Stamp. This change does not add session-retention or SMF-set
features that the UPF does not already support.

## Security boundary and compatibility

The learned-source mode protects an **established** association against replacement
by a different source IP. It does not authenticate the first peer. Configure the
map to restrict first contact as well. Deployments that legitimately move a Node
ID between different source addresses must configure those trusted alternatives
before enabling the move; an unconfigured new address will be rejected.

Source IP authorization does not protect against source-address spoofing or
distinguish peers sharing a NAT address or host. It is not a replacement for
IPsec/NDS-IP or an otherwise secured N4 environment. The UPF does not infer trust
by resolving the self-reported Node ID or by accepting a newer Recovery Time
Stamp as proof of identity.

References:

- [3GPP TS 33.501 V17.14.0, clause 9.9](https://www.etsi.org/deliver/etsi_ts/133500_133599/133501/17.14.00_60/ts_133501v171400p.pdf): protection of N4 and other non-SBA interfaces.
- [3GPP TS 29.244 V17.10.0](https://www.etsi.org/deliver/etsi_ts/129200_129299/129244/17.10.00_60/ts_129244v171000p.pdf): clauses 4.2.2 (locally allocated source port), 5.8.1 (multiple PFCP entities), 6.2.6.2.2 (association replacement and session retention), Table 7.4.4.2-1 (response IEs), Table 8.2.1-1 (Cause values).

These standards define protocol and network security requirements. The learned
source policy and `trustedPeers` configuration are this project's authorization
choices, not requirements that the Node ID equal its transport source.
