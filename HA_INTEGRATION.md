# UPF support for the active-backup SMF draft

This branch starts from `wuyodi/go-upf` main
`616a4ff6cbd2e7de2bccd39399f37425f373bcc8`.

It integrates the PFCP HA paths from `ki225/go-upf` through `7ba258f`, together
with the shared-endpoint/IPv4-pool branch at `2620343` (PRs #1–4, #7–9).
The old target PFCP layout predates the source's association/session and
transactional datapath separation. Those PFCP/forwarder/rule prerequisites
are included so the HA state machine can be reused and tested rather than
reimplemented in the legacy dispatcher.

## Included behavior

- Authorize the configured SMF Set and N4 VIP.
- Transfer control of an existing PFCP session without replacing its UP F-SEID.
- Record and enforce ownership generations on Establishment, Modification,
  Deletion and completed-deletion replay when fencing is enabled.
- Retain report routing and response-source handling needed during takeover.
- Provide the IPv4 pool capability required by the shared-endpoint SSET profile.
  The reserved pool must not overlap SMF or other allocators.

The embedded EES service, its report wiring, charging-journal experiment and
URR MeasurementPeriod research are excluded. Open PRs #5 and #6 are not
implicitly merged. This is not a claim of complete Release 17 MPAS support.
The existing repository's other branches and Drafts are unchanged.

## Deployment and validation

Use the paired SMF and Final-PJ integration drafts. Configure matching
`pfcp.smfSets` and non-3GPP `pfcp.takeoverEnterpriseId` values. VIP assignment
still requires external fencing; generation checking does not elect a leader
or prevent duplicate IP advertisements.

Linux Go 1.26.2: all packages compile; PFCP/rule tests and their race checks
pass. Tests that create a real gtp5g device require the target kernel and
network capabilities. The unprivileged review container returns
`operation not permitted` for `TestGtp5g_CreateRules`; the application startup
test is also environment-limited. Full kernel/UE failover remains required
before this Draft can be marked ready.
