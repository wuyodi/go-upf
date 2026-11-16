package pfcp

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/pkg/factory"
)

func requireAssociationSetupCause(t *testing.T, f *issue1224Fixture, msg message.Message, expected uint8) {
	t.Helper()
	rsp, ok := msg.(*message.AssociationSetupResponse)
	require.True(t, ok, "response type: %T", msg)
	// TS 29.244 V17.10.0 Table 7.4.4.2-1: these IEs are mandatory
	// for both successful and rejected Association Setup Responses.
	require.NotNil(t, rsp.Cause)
	require.NotNil(t, rsp.NodeID)
	require.NotNil(t, rsp.RecoveryTimeStamp)
	cause, err := rsp.Cause.Cause()
	require.NoError(t, err)
	require.Equal(t, expected, cause)
	nodeID, err := rsp.NodeID.NodeID()
	require.NoError(t, err)
	require.Equal(t, f.server.nodeID, nodeID)
	recovery, err := rsp.RecoveryTimeStamp.RecoveryTimeStamp()
	require.NoError(t, err)
	require.True(t, f.server.recoveryTime.Equal(recovery))
	// This denial is a local authorization failure, not a malformed IE.
	for _, extra := range rsp.IEs {
		require.NotEqual(t, ie.OffendingIE, extra.Type)
	}
	t.Logf("Cause=%d NodeID=%s Recovery=%s", cause, nodeID, recovery)
}

func issue1224Setup(seq uint32, nodeID string) *message.AssociationSetupRequest {
	// TS 29.244 V17.10.0 Table 7.4.4.1-1: use a valid request with
	// both mandatory IEs, so rejection cannot be attributed to missing fields.
	return message.NewAssociationSetupRequest(seq, newIeNodeID(nodeID), ie.NewRecoveryTimeStamp(issue1224Recovery))
}

func TestAssociationSetupAuthorization(t *testing.T) {
	t.Run("unassociated source cannot replace owner", func(t *testing.T) {
		f := newIssue1224Fixture(t)
		rsp := f.dispatch(t, f.b, issue1224Setup(2, issue1224NodeA))
		// TS 29.244 V17.10.0 Table 8.2.1-1: 64 is unspecified rejection;
		// 72 is reserved for session-related messages without an association.
		requireAssociationSetupCause(t, f, rsp, 64)
		f.assertRetained(t)
		// A rejected request must not poison the owner's normal recovery path.
		f.accepted(t, f.a, issue1224NodeA, 3)
		f.assertReplaced(t, f.a)
	})
	t.Run("associated source cannot replace another owner", func(t *testing.T) {
		f := newIssue1224Fixture(t)
		f.accepted(t, f.b, "smf-b.lab.invalid", 2)
		other := f.server.rnodes["smf-b.lab.invalid"]
		rsp := f.dispatch(t, f.b, issue1224Setup(3, issue1224NodeA))
		requireAssociationSetupCause(t, f, rsp, 64)
		f.assertRetained(t)
		require.Same(t, other, f.server.rnodes[other.ID])
	})
	t.Run("distinct Node ID establishes separately", func(t *testing.T) {
		f := newIssue1224Fixture(t)
		f.accepted(t, f.b, "smf-b.lab.invalid", 2)
		f.assertRetained(t)
		require.Len(t, f.server.rnodes, 2)
	})
	t.Run("owner can reassociate from a new source port", func(t *testing.T) {
		f := newIssue1224Fixture(t)
		peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.2")})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, peer.Close()) })
		require.NotEqual(t, f.a.LocalAddr().String(), peer.LocalAddr().String())
		// TS 29.244 V17.10.0 clause 4.2.2 permits a locally allocated
		// request port; clause 6.2.6.2.2 requires normal reassociation.
		f.accepted(t, peer, issue1224NodeA, 2)
		f.assertReplaced(t, peer)
	})
}

func TestAssociationSetupConfiguredTrust(t *testing.T) {
	for _, tc := range []struct {
		name      string
		peers     map[string][]string
		nodeID    string
		wantCause uint8
		replaced  bool
	}{
		{"unlisted source", map[string][]string{issue1224NodeA: {"127.0.0.2"}}, issue1224NodeA, 64, false},
		{
			"authorized alternate PFCP entity",
			map[string][]string{issue1224NodeA: {"127.0.0.2", "127.0.0.3"}},
			issue1224NodeA, 1, true,
		},
		{
			"unlisted Node ID on first contact",
			map[string][]string{issue1224NodeA: {"127.0.0.2"}},
			"other.lab.invalid", 64, false,
		},
		{
			"Node ID may differ from source IP",
			map[string][]string{issue1224NodeA: {"127.0.0.2"}, "192.0.2.10": {"127.0.0.3"}},
			"192.0.2.10", 1, false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIssue1224Fixture(t)
			// Install the startup policy on this in-memory fixture; production
			// configuration is not updated by incoming PFCP messages.
			f.server.cfg.Pfcp.TrustedPeers = tc.peers
			rsp := f.dispatch(t, f.b, issue1224Setup(2, tc.nodeID))
			requireAssociationSetupCause(t, f, rsp, tc.wantCause)
			if tc.replaced {
				// TS 29.244 V17.10.0 clauses 5.8.1 and 6.2.6.2.2:
				// explicitly trusted alternate entities can reestablish a Node.
				f.assertReplaced(t, f.b)
			} else {
				f.assertRetained(t)
				if tc.wantCause != 1 {
					require.Len(t, f.server.rnodes, 1)
				} else {
					require.Len(t, f.server.rnodes, 2)
					node := f.server.rnodes[tc.nodeID]
					require.NotNil(t, node)
					require.Equal(t, f.b.LocalAddr().String(), node.addr.String())
				}
			}
		})
	}
}

func TestAssociationSourceAddressPolicy(t *testing.T) {
	for _, tc := range []struct {
		name    string
		allowed string
		peer    net.Addr
		want    bool
	}{
		{"IPv4", "192.0.2.1", &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 12345}, true},
		{"mapped IPv4", "192.0.2.1", &net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.1")}, true},
		{"IPv6", "2001:db8::1", &net.UDPAddr{IP: net.ParseIP("2001:db8::1")}, true},
		{"scoped IPv6", "fe80::1%eth0", &net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth0"}, true},
		{"wrong scope", "fe80::1%eth0", &net.UDPAddr{IP: net.ParseIP("fe80::1"), Zone: "eth1"}, false},
		{"invalid configured IP", "bad-address", &net.UDPAddr{IP: net.ParseIP("192.0.2.1")}, false},
		{"nil", "192.0.2.1", nil, false},
		{"typed nil", "192.0.2.1", (*net.UDPAddr)(nil), false},
		{"not UDP", "192.0.2.1", &net.IPAddr{IP: net.ParseIP("192.0.2.1")}, false},
		{"missing IP", "192.0.2.1", &net.UDPAddr{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &PfcpServer{cfg: &factory.Config{Pfcp: &factory.Pfcp{
				TrustedPeers: map[string][]string{issue1224NodeA: {tc.allowed}},
			}}}
			require.Equal(t, tc.want, s.authorizedAssociationPeer(issue1224NodeA, tc.peer))
		})
	}
}
