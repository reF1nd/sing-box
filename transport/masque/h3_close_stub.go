//go:build !with_quic

package masque

func isHTTP3NormalStreamClose(err error) bool {
	return false
}
