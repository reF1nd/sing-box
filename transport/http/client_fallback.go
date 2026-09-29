package http

import "errors"

// ReportTunnelError makes a failed HTTP/3 tunnel eligible for version fallback
// on the next connection attempt. Callers must exclude intentional shutdowns
// and network changes before reporting a session error.
func (c *Client) ReportTunnelError(err error) {
	if !c.disableVersionFallback && errors.Is(err, ErrHTTP3Unavailable) {
		c.markHTTP3Broken()
	}
}
