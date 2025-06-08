//go:build !with_quic

package adapter

func classifyQUICConnectionFailure(error) (bool, bool) {
	return false, false
}
