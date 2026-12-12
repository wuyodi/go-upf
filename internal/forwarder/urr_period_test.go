package forwarder

import (
	"testing"
	"time"

	"github.com/khirono/go-nl"
	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"

	"github.com/free5gc/go-gtp5gnl"
)

func TestURRKernelMeasurementPeriodUsesSeconds(t *testing.T) {
	g := &Gtp5g{}
	for _, seconds := range []uint32{1, 10, 3600, ^uint32(0)} {
		duration := time.Duration(seconds) * time.Second
		create, err := g.BuildCreateURRPlan(1, ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementPeriod(duration)))
		require.NoError(t, err)
		require.Equal(t, duration, create.MeasurePeriod) // Userspace timer still needs a duration.
		update, err := g.BuildUpdateURRPlan(1, ie.NewUpdateURR(ie.NewURRID(1), ie.NewMeasurementPeriod(duration)))
		require.NoError(t, err)
		for _, plan := range []*URRPlan{create, update} {
			found := false
			for _, attr := range plan.Attrs {
				if attr.Type == gtp5gnl.URR_MEASUREMENT_PERIOD {
					require.Equal(t, nl.AttrU32(seconds), attr.Value)
					found = true
				}
			}
			require.True(t, found)
		}
	}
}
