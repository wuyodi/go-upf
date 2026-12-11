package pfcp

import (
	"encoding/binary"
	"net"

	"github.com/wmnsk/go-pfcp/ie"
)

// Private PFCP IE shared with the paired SMF. Generation zero in an
// Association Setup Response advertises version 1 of the extension.
const takeoverGenerationIE = 0x8001

// TS 29.244 5.9: the generation is carried as a vendor-specific IE.
// It is mandatory on session writes once an opted-in session is fenced.
func newTakeoverGenerationIE(enterprise uint16, generation uint64) *ie.IE {
	payload := make([]byte, 9)
	payload[0] = 1
	binary.BigEndian.PutUint64(payload[1:], generation)
	return ie.NewVendorSpecificIE(takeoverGenerationIE, enterprise, payload)
}

// A zero generation with valid=true means the request did not carry our IE.
func takeoverGeneration(fields []*ie.IE, enterprise uint16) (uint64, bool) {
	var generation uint64
	for _, field := range fields {
		if field.Type != takeoverGenerationIE || field.EnterpriseID != enterprise {
			continue
		}
		if generation != 0 || len(field.Payload) != 9 || field.Payload[0] != 1 {
			return 0, false
		}
		generation = binary.BigEndian.Uint64(field.Payload[1:])
		if generation == 0 || generation > uint64(1<<63-1) {
			return 0, false
		}
	}
	return generation, true
}

func (d *Dispatcher) requestGeneration(association *PFCPAssociation, fields []*ie.IE) (uint64, bool) {
	if d.node.takeoverEnterpriseID == 0 || association.smfSet == "" {
		return 0, true
	}
	return takeoverGeneration(fields, d.node.takeoverEnterpriseID)
}

// authorizeTakeoverGeneration runs before any datapath change. Equal generations
// keep the recorded controller; only a higher generation can change it, and only
// with a CP F-SEID. Members behind a shared N4 VIP have the same Node ID, so a
// takeover from them carries the CP F-SEID alone; sessionRequestControl has
// already checked that the sender belongs to the session's SMF Set.
func (d *Dispatcher) authorizeTakeoverGeneration(
	sess *Session, fields []*ie.IE, hasTakeoverControl bool, control sessionControl, from net.Addr,
) (uint64, bool) {
	enterprise := d.node.takeoverEnterpriseID
	if enterprise == 0 || sess.association.smfSet == "" {
		return 0, true
	}
	generation, valid := d.requestGeneration(sess.association, fields)
	reject := func(reason string) (uint64, bool) {
		sess.log.Warnf("Generation check rejected PFCP request: %s: UP SEID %#x, CP SEID %#x, "+
			"request generation %d, current generation %d, source %v",
			reason, sess.LocalID, sess.RemoteID, generation, sess.ownershipGeneration, from)
		return 0, false
	}
	if !valid {
		return reject("malformed generation IE")
	}
	if generation < sess.ownershipGeneration {
		return reject("stale or missing generation")
	}
	if generation == 0 {
		return 0, true // Backward compatibility ends at the first accepted generation.
	}
	sameControl := sess.ownershipGenerationControlVersion == sess.controlVersion &&
		control.association == sess.association && control.seid == sess.RemoteID &&
		control.address != nil && sess.matchesControlAddress(control.address)
	if generation > sess.ownershipGeneration && !hasTakeoverControl {
		return reject("higher generation without CP F-SEID")
	}
	if generation == sess.ownershipGeneration && !sameControl {
		return reject("current generation from a different controller")
	}
	if generation > sess.ownershipGeneration {
		sess.log.Infof("Takeover generation accepted: UP SEID %#x, CP SEID %#x, generation %d -> %d, source %v",
			sess.LocalID, sess.RemoteID, sess.ownershipGeneration, generation, from)
	}
	return generation, true
}
