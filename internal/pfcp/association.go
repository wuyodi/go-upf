package pfcp

import (
	"net"
	"net/netip"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

func (s *PfcpServer) handleAssociationSetupRequest(
	req *message.AssociationSetupRequest,
	addr net.Addr,
) {
	s.log.Infoln("handleAssociationSetupRequest")

	// 1. Validate NodeID IE (Mandatory)
	if req.NodeID == nil {
		s.log.Errorf("Association Setup failed: mandatory IE missing: NodeID")
		return
	}

	// 2. Validate NodeID IE can be parsed correctly
	rnodeid, err := req.NodeID.NodeID()
	if err != nil {
		s.log.Errorf("Association Setup failed: mandatory IE incorrect: NodeID parse error: %v", err)
		return
	}

	// 3. Validate NodeID is not empty
	if rnodeid == "" {
		s.log.Errorf("Association Setup failed: mandatory IE incorrect: NodeID is empty")
		return
	}

	// 4. Validate RecoveryTimeStamp IE (Mandatory)
	if req.RecoveryTimeStamp == nil {
		s.log.Errorf("Association Setup failed: mandatory IE missing: RecoveryTimeStamp")
		return
	}

	// 5. Validate RecoveryTimeStamp can be parsed
	_, err = req.RecoveryTimeStamp.RecoveryTimeStamp()
	if err != nil {
		s.log.Errorf("Association Setup failed: mandatory IE incorrect: RecoveryTimeStamp parse error: %v", err)
		return
	}

	// TS 33.501 V17.14.0 clause 9.9 requires a protected N4 trust boundary.
	// This local source policy supplements that protection: authorize before
	// destructive reassociation, rather than trusting the claimed Node ID.
	if !s.authorizedAssociationPeer(rnodeid, addr) {
		s.log.Warnf("Association Setup rejected: peer %v is not authorized for Node ID %q", addr, rnodeid)
		// TS 29.244 V17.10.0 clause 6.2.6.2.2 and Table 8.2.1-1:
		// reject an unauthorized request with cause 64, not missing-association
		// cause 72 (which is for session-related messages). Table 7.4.4.2-1
		// requires Node ID, Cause and Recovery Time Stamp in this response.
		rsp := message.NewAssociationSetupResponse(req.Header.SequenceNumber,
			newIeNodeID(s.nodeID), ie.NewCause(ie.CauseRequestRejected),
			ie.NewRecoveryTimeStamp(s.recoveryTime))
		if sendErr := s.sendRspTo(rsp, addr); sendErr != nil {
			s.log.Errorln(sendErr)
		}
		return
	}

	// TS 29.244 V17.10.0 clause 6.2.6.2.2, with no Session Retention
	// Information: retain normal authorized reassociation semantics below.
	// deleting the existing PFCP association and associated PFCP sessions,
	// if a PFCP association was already established for the Node ID
	// received in the request, regardless of the Recovery Timestamp
	// received in the request.
	if node, ok := s.rnodes[rnodeid]; ok {
		s.log.Infof("delete node: %#+v\n", node)
		node.Reset()
		delete(s.rnodes, rnodeid)
	}
	node := s.NewNode(rnodeid, addr, s.driver)
	s.rnodes[rnodeid] = node

	rsp := message.NewAssociationSetupResponse(
		req.Header.SequenceNumber,
		newIeNodeID(s.nodeID),
		ie.NewCause(ie.CauseRequestAccepted),
		ie.NewRecoveryTimeStamp(s.recoveryTime),
		// TODO:
		// ie.NewUPFunctionFeatures(),
	)

	err = s.sendRspTo(rsp, addr)
	if err != nil {
		s.log.Errorln(err)
		return
	}
}

// authorizedAssociationPeer applies a local source policy, not cryptographic
// authentication (TS 33.501 V17.14.0 clause 9.9). With a configured map, every
// Node ID/source pair must be explicitly permitted, including first contact.
// Without one, the first source is learned and an established association can
// only be replaced from that IP/zone. Configure alternative trusted sources for
// legitimate multi-entity nodes (TS 29.244 V17.10.0 clauses 5.8.1 and 6.2.6.2.2).
func (s *PfcpServer) authorizedAssociationPeer(nodeID string, addr net.Addr) bool {
	peer, ok := addr.(*net.UDPAddr)
	if !ok || peer == nil || peer.IP.To16() == nil || peer.IP.IsUnspecified() || peer.IP.IsMulticast() {
		return false
	}
	if s.cfg != nil && s.cfg.Pfcp != nil && len(s.cfg.Pfcp.TrustedPeers) != 0 {
		for _, address := range s.cfg.Pfcp.TrustedPeers[nodeID] {
			ip, err := netip.ParseAddr(address)
			if err == nil && net.IP(ip.AsSlice()).Equal(peer.IP) && ip.Zone() == peer.Zone {
				return true
			}
		}
		return false
	}
	node, exists := s.rnodes[nodeID]
	return !exists || node.matchesPeer(addr)
}

func (s *PfcpServer) handleAssociationUpdateRequest(
	req *message.AssociationUpdateRequest,
	addr net.Addr,
) {
	s.log.Infoln("handleAssociationUpdateRequest not supported")
}

func (s *PfcpServer) handleAssociationReleaseRequest(
	req *message.AssociationReleaseRequest,
	addr net.Addr,
) {
	s.log.Infoln("handleAssociationReleaseRequest")

	if req.NodeID == nil {
		s.log.Errorf("Association Release failed: mandatory IE missing: NodeID")
		s.sendAssociationReleaseResponse(req, addr, ie.CauseMandatoryIEMissing, ie.NewOffendingIE(ie.NodeID))
		return
	}
	rnodeid, err := req.NodeID.NodeID()
	if err != nil || rnodeid == "" {
		s.log.Errorf("Association Release failed: mandatory IE incorrect: NodeID[% x]", req.NodeID.Payload)
		s.sendAssociationReleaseResponse(req, addr, ie.CauseMandatoryIEIncorrect, ie.NewOffendingIE(ie.NodeID))
		return
	}

	if node, ok := s.rnodes[rnodeid]; ok {
		// A peer releases its own association only
		if !node.matchesPeer(addr) {
			s.log.Warnf("Association Release rejected: peer %v does not match Node ID %q", addr, rnodeid)
			s.sendAssociationReleaseResponse(req, addr, ie.CauseRequestRejected)
			return
		}
		s.log.Infof("delete node: %#+v\n", node)
		node.Reset()
		delete(s.rnodes, rnodeid)
	}
	s.sendAssociationReleaseResponse(req, addr, ie.CauseRequestAccepted)
}

func (s *PfcpServer) sendAssociationReleaseResponse(
	req *message.AssociationReleaseRequest,
	addr net.Addr,
	cause uint8,
	ies ...*ie.IE,
) {
	rsp := message.NewAssociationReleaseResponse(
		req.Header.SequenceNumber,
		newIeNodeID(s.nodeID),
		ie.NewCause(cause),
		ies...,
	)
	if err := s.sendRspTo(rsp, addr); err != nil {
		s.log.Errorln(err)
	}
}

func newIeNodeID(nodeID string) *ie.IE {
	ip := net.ParseIP(nodeID)
	if ip != nil {
		if ip.To4() != nil {
			return ie.NewNodeID(nodeID, "", "")
		}
		return ie.NewNodeID("", nodeID, "")
	}
	return ie.NewNodeID("", "", nodeID)
}
