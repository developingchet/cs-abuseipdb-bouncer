package bouncer

import (
	"net/http"
	"strings"
)

const decisionStreamPath = "/v1/decisions/stream"

// fullStreamTransport asks the LAPI decision stream for every decision. By
// default the LAPI sends only the longest decision per address, whatever its
// origin, so a local detection of an address that is also on a blocklist would
// never arrive. go-cs-bouncer has no option for the parameter. An LAPI that
// does not know it ignores it and keeps sending the longest decision only.
type fullStreamTransport struct {
	base http.RoundTripper
}

func (t fullStreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, decisionStreamPath) {
		req = req.Clone(req.Context())
		query := req.URL.Query()
		query.Set("dedup", "false")
		req.URL.RawQuery = query.Encode()
	}
	return t.base.RoundTrip(req)
}
