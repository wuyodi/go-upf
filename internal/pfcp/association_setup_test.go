package pfcp

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/internal/forwarder"
	"github.com/free5gc/go-upf/pkg/factory"
)

// This local-only fixture keeps the production dispatcher, association handler,
// session indexes, Reset and Close unchanged. Only the forwarding driver is a
// recording mock. No kernel forwarding, arbitrary destination or live UPF is used.
type issue1224RemovedRule struct {
	seid uint64
	kind string
	id   uint32
}

type issue1224Driver struct {
	forwarder.Empty
	removed []issue1224RemovedRule
}

func (d *issue1224Driver) BuildRemovePDRPlan(_ uint64, req *ie.IE) (*forwarder.PDRPlan, error) {
	id, err := req.PDRID()
	return &forwarder.PDRPlan{Op: forwarder.OpRemove, PDRID: id}, err
}

func (d *issue1224Driver) BuildRemoveFARPlan(_ uint64, req *ie.IE) (*forwarder.FARPlan, error) {
	id, err := req.FARID()
	return &forwarder.FARPlan{Op: forwarder.OpRemove, FARID: id}, err
}

func (d *issue1224Driver) ExecuteModificationPlan(
	plan *forwarder.ModificationPlan,
) (*forwarder.ExecutionResult, error) {
	for _, p := range plan.RemovePDRs {
		d.removed = append(d.removed, issue1224RemovedRule{plan.SEID, "PDR", uint32(p.PDRID)})
	}
	for _, p := range plan.RemoveFARs {
		d.removed = append(d.removed, issue1224RemovedRule{plan.SEID, "FAR", p.FARID})
	}
	return forwarder.NewExecutionResult(), nil
}

type issue1224Fixture struct {
	server   *PfcpServer
	driver   *issue1224Driver
	a, b     *net.UDPConn
	old      *RemoteNode
	sessions []*Sess
}

const issue1224NodeA = "smf-a.lab.invalid"

var issue1224Recovery = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func newIssue1224Fixture(t *testing.T) *issue1224Fixture {
	t.Helper()
	listen := func(ip string) *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if closeErr := conn.Close(); closeErr != nil {
				t.Errorf("close fixture socket: %v", closeErr)
			}
		})
		return conn
	}
	d := &issue1224Driver{}
	s := NewPfcpServer(&factory.Config{Pfcp: &factory.Pfcp{
		Addr: "127.0.0.1", NodeID: "127.0.0.8", RetransTimeout: time.Minute,
	}}, d)
	s.conn = listen("127.0.0.1")
	s.recoveryTime = issue1224Recovery
	t.Cleanup(s.stopTrTimers)
	f := &issue1224Fixture{server: s, driver: d, a: listen("127.0.0.2"), b: listen("127.0.0.3")}
	f.accepted(t, f.a, issue1224NodeA, 1)
	f.old = s.rnodes[issue1224NodeA]
	if f.old == nil || f.old.addr.String() != f.a.LocalAddr().String() {
		t.Fatal("fixture did not establish association with source A")
	}
	// Seed existing sessions using the production allocation and Apply functions.
	// Both sessions deliberately reuse rule IDs: rule identity includes the SEID.
	for _, remoteID := range []uint64{101, 102} {
		sess := f.old.NewSess(remoteID)
		sess.ApplyCreatePDR(&forwarder.PDRPlan{PDRID: 11})
		sess.ApplyCreateFAR(&forwarder.FARPlan{FARID: 22})
		f.sessions = append(f.sessions, sess)
	}
	f.assertRetained(t)
	return f
}

// dispatch serializes and parses the request before calling the unchanged
// production dispatcher. Only the response traverses local UDP sockets.
func (f *issue1224Fixture) dispatch(t *testing.T, peer *net.UDPConn, req message.Message) message.Message {
	t.Helper()
	wire := make([]byte, req.MarshalLen())
	if err := req.MarshalTo(wire); err != nil {
		t.Fatal(err)
	}
	if err := validatePfcpPacketLength(wire); err != nil {
		t.Fatal(err)
	}
	decoded, err := message.Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	rx := NewRxTransaction(f.server, peer.LocalAddr(), decoded.Sequence())
	f.server.rxTrans[rx.id] = rx
	if dispatchErr := f.server.reqDispacher(decoded, peer.LocalAddr()); dispatchErr != nil {
		t.Fatal(dispatchErr)
	}
	// The handler is synchronous: an empty response buffer here is an observed
	// absence of response, rather than an assumption based on a sleep.
	if len(rx.msgBuf) == 0 {
		return nil
	}
	if deadlineErr := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	buf := make([]byte, MAX_PFCP_MSG_LEN)
	n, from, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	if from.String() != f.server.conn.LocalAddr().String() || !bytes.Equal(buf[:n], rx.msgBuf) {
		t.Fatal("captured response does not match the production transaction")
	}
	rsp, err := message.Parse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	if rsp.Sequence() != req.Sequence() {
		t.Fatalf("response sequence = %d, want %d", rsp.Sequence(), req.Sequence())
	}
	return rsp
}

func (f *issue1224Fixture) accepted(t *testing.T, peer *net.UDPConn, nodeID string, seq uint32) {
	t.Helper()
	// TS 29.244 V17.10.0 Table 7.4.4.1-1 requires Node ID and Recovery
	// Time Stamp. The Node ID need not equal the source IP (clause 5.8.1).
	req := message.NewAssociationSetupRequest(seq,
		ie.NewNodeID("", "", nodeID), ie.NewRecoveryTimeStamp(issue1224Recovery))
	rsp, ok := f.dispatch(t, peer, req).(*message.AssociationSetupResponse)
	if !ok {
		t.Fatal("expected a decoded Association Setup Response")
	}
	// TS 29.244 V17.10.0 Table 7.4.4.2-1 requires these response IEs.
	if rsp.Cause == nil || rsp.NodeID == nil || rsp.RecoveryTimeStamp == nil {
		t.Fatal("Association Setup Response is missing a mandatory IE")
	}
	cause, err := rsp.Cause.Cause()
	// TS 29.244 V17.10.0 Table 8.2.1-1 assigns value 1 to acceptance.
	if err != nil || cause != 1 {
		t.Fatalf("Cause = %d, err = %v; want 1 (request accepted)", cause, err)
	}
	id, err := rsp.NodeID.NodeID()
	if err != nil || id != f.server.nodeID {
		t.Fatalf("response Node ID = %q, err = %v", id, err)
	}
	recovery, err := rsp.RecoveryTimeStamp.RecoveryTimeStamp()
	if err != nil || !recovery.Equal(f.server.recoveryTime) {
		t.Fatalf("response Recovery Time Stamp = %v, err = %v", recovery, err)
	}
	t.Logf("response: peer=%s node=%s sequence=%d Cause=%d NodeID=%s Recovery=%s",
		peer.LocalAddr(), nodeID, seq, cause, id, recovery.Format(time.RFC3339))
}

func (f *issue1224Fixture) assertRetained(t *testing.T) {
	t.Helper()
	if f.server.rnodes[issue1224NodeA] != f.old {
		t.Error("source A's established association was replaced")
	}
	if len(f.old.sess) != len(f.sessions) {
		t.Errorf("old association has %d sessions; want %d", len(f.old.sess), len(f.sessions))
	}
	for _, expected := range f.sessions {
		sess, err := f.server.lnode.Sess(expected.LocalID)
		if err != nil || sess != expected {
			t.Errorf("original session %d was removed: %v", expected.LocalID, err)
		}
		if len(expected.PDRIDs) != 1 || len(expected.FARIDs) != 1 {
			t.Errorf("original session %d lost forwarding rule state", expected.LocalID)
		}
	}
	if len(f.driver.removed) != 0 {
		t.Errorf("unexpected forwarding-rule removals: %+v", f.driver.removed)
	}
}

func (f *issue1224Fixture) assertReplaced(t *testing.T, peer *net.UDPConn) {
	t.Helper()
	current := f.server.rnodes[issue1224NodeA]
	if current == nil || current == f.old || current.addr.String() != peer.LocalAddr().String() {
		t.Fatal("association was not replaced with the new source address")
	}
	if len(f.old.sess) != 0 || len(current.sess) != 0 {
		t.Fatal("expected old sessions to be cleared and the replacement to start empty")
	}
	wantRules := make(map[issue1224RemovedRule]int)
	for _, sess := range f.sessions {
		if _, err := f.server.lnode.Sess(sess.LocalID); err == nil {
			t.Errorf("old local session %d is still present", sess.LocalID)
		}
		if len(sess.PDRIDs) != 0 || len(sess.FARIDs) != 0 {
			t.Errorf("session %d rule state was not cleared", sess.LocalID)
		}
		wantRules[issue1224RemovedRule{sess.LocalID, "PDR", 11}]++
		wantRules[issue1224RemovedRule{sess.LocalID, "FAR", 22}]++
	}
	for _, rule := range f.driver.removed {
		wantRules[rule]--
	}
	for rule, count := range wantRules {
		if count != 0 {
			t.Errorf("rule removal mismatch for %+v: %d", rule, count)
		}
	}
	t.Logf("observed: association_source=%s old_sessions=%d new_sessions=%d removed_rules=%+v",
		current.addr, len(f.old.sess), len(current.sess), f.driver.removed)
}

// This requirement is conditional on A being trusted and B not being trusted.
// It does not claim that TS 29.244 forbids legitimate reassociation from a new
// address, or that this fixture tests a deployment's outer N4 security boundary.
func TestIssue1224UntrustedSourceMustPreserveExistingState(t *testing.T) {
	f := newIssue1224Fixture(t)
	// Do not require acceptance: the same state invariant must also hold when
	// the fix rejects this request. Rejection encoding is checked separately.
	req := message.NewAssociationSetupRequest(2,
		ie.NewNodeID("", "", issue1224NodeA), ie.NewRecoveryTimeStamp(issue1224Recovery))
	f.dispatch(t, f.b, req)
	f.assertRetained(t)
	if node := f.server.rnodes[issue1224NodeA]; node != nil && node.addr.String() != f.a.LocalAddr().String() {
		t.Errorf("association now points to source B: %s", node.addr)
	}
}
