package dialer

import (
	"github.com/sagernet/sing/common/control"
)

type UDPListener interface {
	UDPListenerBaseControl() (control.Func, bool)
	UDPListenerControl() (control.Func, bool)
	OnUDPSocketCreated(conn any) (func(), error)
}
