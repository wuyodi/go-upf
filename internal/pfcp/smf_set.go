package pfcp

import (
	"bytes"
	"fmt"
	"net"
	"strings"

	"github.com/sirupsen/logrus"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/go-upf/pkg/factory"
	logger_util "github.com/free5gc/util/logger"
)

// A shared association belongs to one SMF Set Node ID at its configured VIP.
func (n *LocalNode) smfSetMembership(req *message.AssociationSetupRequest, nodeID string, addr net.Addr) (string, uint8, uint16) {
	peer, ok := addr.(*net.UDPAddr)
	setID := strings.ToLower(nodeID)
	vip, shared := n.smfSets[setID][setID]
	if !shared {
		// A peer using a reserved VIP must use the matching Set Node ID.
		if ok && peer != nil {
			for set, members := range n.smfSets {
				if net.ParseIP(members[set]).Equal(peer.IP) {
					return "", ie.CauseRequestRejected, 0
				}
			}
		}
		if req.CPFunctionFeatures != nil && req.CPFunctionFeatures.HasSSET() {
			return "", ie.CauseRequestRejected, 0
		}
		return "", ie.CauseRequestAccepted, 0
	}
	if req.CPFunctionFeatures == nil {
		return "", ie.CauseConditionalIEMissing, ie.CPFunctionFeatures
	}
	features, err := req.CPFunctionFeatures.CPFunctionFeatures()
	if err != nil {
		return "", ie.CauseMandatoryIEIncorrect, ie.CPFunctionFeatures
	}
	const multipleAssociationsFeature = 1 << 5 // TS 29.244, table 8.2.58-1
	if nodeID != setID || !ok || peer == nil || !net.ParseIP(vip).Equal(peer.IP) ||
		!req.CPFunctionFeatures.HasSSET() || features[0]&multipleAssociationsFeature != 0 ||
		req.SMFSetID != nil || len(req.AlternativeSMFIPAddress) != 0 {
		return "", ie.CauseRequestRejected, 0
	}
	if len(n.ueIPv4Pools) == 0 {
		return "", ie.CauseServiceNotSupported, 0
	}
	return setID, ie.CauseRequestAccepted, 0
}

type sessionControl struct {
	association *PFCPAssociation
	address     *net.UDPAddr
	seid        uint64
	fseid       *ie.IE
}

// Resolve the proposed controller without changing the session or datapath.
func (d *Dispatcher) sessionRequestControl(
	sess *Session, nodeID, cpFSEID *ie.IE, addr net.Addr,
) (sessionControl, uint8, uint16) {
	control := sessionControl{
		association: sess.association, address: sess.controlAddress, seid: sess.RemoteID, fseid: sess.controlFSEID,
	}
	if !d.ownsSession(sess, addr) {
		return control, ie.CauseRequestRejected, 0
	}
	if nodeID != nil {
		id, err := nodeID.NodeID()
		if err != nil || id == "" {
			return control, ie.CauseMandatoryIEIncorrect, ie.NodeID
		}
		if id != sess.association.PeerNodeID {
			return control, ie.CauseRequestRejected, 0
		}
	}
	if cpFSEID != nil {
		peer := addr.(*net.UDPAddr) // verified by the association ownership check
		control.address = &net.UDPAddr{IP: peer.IP, Port: factory.UpfPfcpDefaultPort, Zone: peer.Zone}
		var valid bool
		control.address, control.seid, valid = parseControlFSEID(cpFSEID, peer)
		if !valid {
			return control, ie.CauseMandatoryIEIncorrect, ie.FSEID
		}
		control.fseid = cpFSEID
		if controlFSEIDInUse(d.node, sess, control.association, control.address, control.seid) {
			return control, ie.CauseRequestRejected, 0
		}
	}
	return control, ie.CauseRequestAccepted, 0
}

func controlFSEIDInUse(node *LocalNode, sess *Session, assoc *PFCPAssociation, address *net.UDPAddr, seid uint64) bool {
	for localSEID := range assoc.sessionIDs {
		current, err := node.Session(localSEID)
		if err == nil && current != sess && current.RemoteID == seid && current.matchesControlAddress(address) {
			return true
		}
	}
	return false
}

// TS 29.244 5.8.1 and 5.22.3 (4): the CP F-SEID can advertise a different IP.
// Use it as the destination for subsequent session requests, including reports.
func parseControlFSEID(field *ie.IE, peer *net.UDPAddr) (*net.UDPAddr, uint64, bool) {
	fseid, err := field.FSEID()
	if err != nil || fseid.SEID == 0 {
		return nil, 0, false
	}
	v4 := fseid.IPv4Address.To4()
	v6 := fseid.IPv6Address.To16()
	if v6.To4() != nil || v6.IsUnspecified() || v6.IsMulticast() {
		v6 = nil
	}
	if v4.IsUnspecified() || v4.IsMulticast() || v4.Equal(net.IPv4bcast) {
		v4 = nil
	}
	// When both are present, prefer the family that carried the request.
	ip := v4
	if ip == nil || (v6 != nil && peer.IP.To4() == nil) {
		ip = v6
	}
	if ip == nil {
		return nil, 0, false
	}
	zone := ""
	if ip.To4() == nil && ip.IsLinkLocalUnicast() {
		zone = peer.Zone
	}
	return &net.UDPAddr{IP: ip, Port: factory.UpfPfcpDefaultPort, Zone: zone}, fseid.SEID, true
}

func (s *Session) applySessionControl(control sessionControl) {
	transferred := s.association != control.association
	if !transferred && s.RemoteID == control.seid && s.controlAddress != nil &&
		s.matchesControlAddress(control.address) {
		// A change to the non-selected address in a dual-stack F-SEID
		// also invalidates reports identifying the previous F-SEID.
		if control.fseid != nil && (s.controlFSEID == nil || !bytes.Equal(s.controlFSEID.Payload, control.fseid.Payload)) {
			s.controlFSEID = control.fseid
			s.controlVersion++
		}
		return
	}
	if transferred {
		delete(s.association.sessionIDs, s.LocalID)
		control.association.sessionIDs[s.LocalID] = struct{}{}
		s.association = control.association
	}
	s.RemoteID = control.seid
	s.controlAddress = control.address
	s.controlFSEID = control.fseid
	s.controlVersion++
	s.log = control.association.log.WithFields(logrus.Fields{
		logger_util.FieldUserPlaneSEID:    fmt.Sprintf("%#x", s.LocalID),
		logger_util.FieldControlPlaneSEID: fmt.Sprintf("%#x", control.seid),
	})
	if transferred {
		s.log.Info("PFCP session control transferred")
	} else {
		s.log.Debug("PFCP session CP F-SEID updated")
	}
}
