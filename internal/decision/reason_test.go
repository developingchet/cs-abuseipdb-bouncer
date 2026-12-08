package decision

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPublicScenario(t *testing.T) {
	tests := []struct {
		name     string
		origin   string
		scenario string
		want     string
	}{
		{"cscli default ban from localhost", "cscli", "manual 'ban' from 'localhost'", ManualReason},
		{"cscli default ban from host name", "cscli", "manual 'ban' from 'web-01'", ManualReason},
		{"cscli default captcha", "cscli", "manual 'captcha' from 'web-01'", ManualReason},
		{"cscli default throttle", "cscli", "manual 'throttle' from 'edge.example.com'", ManualReason},
		{
			"cscli default with generated login",
			"cscli",
			"manual 'ban' from '0f3c2a9b8d7e4f6a1b2c3d4e5f6a7b8cXk9mQ2pR7sT4vW1y'",
			ManualReason,
		},
		{"cscli default with empty login", "cscli", "manual 'ban' from ''", ManualReason},
		{"cscli default with quote in login", "cscli", "manual 'ban' from 'o'brien'", ManualReason},
		{"cscli operator reason", "cscli", "manual ban", "manual ban"},
		{"cscli operator reason naming a host", "cscli", "brute force seen on web-01", "brute force seen on web-01"},
		{"cscli reason with text after the login", "cscli", "manual 'ban' from 'web-01' by ops", "manual 'ban' from 'web-01' by ops"},
		{"cscli reason with text before the default", "cscli", "note: manual 'ban' from 'web-01'", "note: manual 'ban' from 'web-01'"},
		{"cscli capitalised prefix", "cscli", "Manual 'ban' from 'web-01'", "Manual 'ban' from 'web-01'"},
		{"cscli empty reason", "cscli", "", ""},
		{"crowdsec scenario", "crowdsec", "crowdsecurity/ssh-bf", "crowdsecurity/ssh-bf"},
		{"crowdsec origin keeps default-shaped text", "crowdsec", "manual 'ban' from 'web-01'", "manual 'ban' from 'web-01'"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, PublicScenario(tt.origin, tt.scenario))
		})
	}
}

func TestScrubDefaultReason(t *testing.T) {
	tests := []struct {
		scenario string
		want     string
	}{
		{"manual 'ban' from 'web-01'", ManualReason},
		{"manual 'captcha' from 'localhost'", ManualReason},
		{"crowdsecurity/ssh-bf", "crowdsecurity/ssh-bf"},
		{"manual ban", "manual ban"},
	}
	for _, tt := range tests {
		t.Run(tt.scenario, func(t *testing.T) {
			assert.Equal(t, tt.want, ScrubDefaultReason(tt.scenario))
		})
	}
}
