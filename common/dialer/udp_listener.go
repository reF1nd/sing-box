package dialer

import (
	"github.com/sagernet/sing/common/control"
)

type UDPListener interface {
	UDPListenerBaseControl() (control.Func, bool)
	UDPListenerControl() (control.Func, bool)
	UDPEgressControl() control.Func
	OnUDPSocketCreated(conn any) (func(), error)
}
