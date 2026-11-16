package factory

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateTrustedPeers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		peers map[string][]string
		valid bool
	}{
		{"unconfigured", nil, true},
		{"empty", map[string][]string{}, true},
		{"FQDN with alternatives", map[string][]string{"smf.example.net": {"192.0.2.1", "2001:db8::1"}}, true},
		{"IP Node ID with distinct source", map[string][]string{"192.0.2.1": {"192.0.2.2"}}, true},
		{"scoped IPv6", map[string][]string{"smf.example.net": {"fe80::1%eth0"}}, true},
		{"empty Node ID", map[string][]string{"": {"192.0.2.1"}}, false},
		{"invalid Node ID", map[string][]string{"not a host": {"192.0.2.1"}}, false},
		{"no source", map[string][]string{"smf.example.net": {}}, false},
		{"DNS source", map[string][]string{"smf.example.net": {"source.example.net"}}, false},
		{"CIDR source", map[string][]string{"smf.example.net": {"192.0.2.0/24"}}, false},
		{"unspecified source", map[string][]string{"smf.example.net": {"0.0.0.0"}}, false},
		{"mapped unspecified source", map[string][]string{"smf.example.net": {"::ffff:0.0.0.0"}}, false},
		{"mapped multicast source", map[string][]string{"smf.example.net": {"::ffff:224.0.0.1"}}, false},
		{"multicast source", map[string][]string{"smf.example.net": {"ff02::1"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := (&Pfcp{TrustedPeers: tc.peers}).validateTrustedPeers()
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestReadConfigTrustedPeers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source string
		valid  bool
	}{
		{"valid policy is loaded", "127.0.0.2", true},
		{"invalid policy fails startup", "bad-address", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := `version: 1.0.3
pfcp:
  addr: 127.0.0.8
  nodeID: 127.0.0.8
  retransTimeout: 1s
  trustedPeers:
    smf.example.net:
      - ` + tc.source + `
gtpu:
  forwarder: gtp5g
dnnList:
  - dnn: internet
    cidr: 10.60.0.0/16
logger:
  enable: false
  level: info
`
			path := filepath.Join(t.TempDir(), "upfcfg.yaml")
			require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
			cfg, err := ReadConfig(path)
			if tc.valid {
				require.NoError(t, err)
				require.Equal(t, []string{tc.source}, cfg.Pfcp.TrustedPeers["smf.example.net"])
			} else {
				require.ErrorContains(t, err, "pfcp.trustedPeers")
			}
		})
	}
}
