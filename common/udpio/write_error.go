package udpio

import (
	"errors"
	"fmt"
	"syscall"

	N "github.com/sagernet/sing/common/network"
)

// DatagramWriteDrops reports packet-local failures after the writer has
// processed the batch. It must not wrap EMSGSIZE: a join containing a fatal
// error must not be mistaken for a wholly recoverable error by sing's copier.
type DatagramWriteDrops struct {
	Busy     int
	TooLarge int
}

func (d *DatagramWriteDrops) Error() string {
	return fmt.Sprintf("UDP write drops: busy=%d, too_large=%d", d.Busy, d.TooLarge)
}

// Add is only for errors from an actual datagram send, never socket creation,
// binding, token lookup or other session setup. EAGAIN belongs to netpoll.
func (d *DatagramWriteDrops) Add(err error) bool {
	switch {
	case N.IsPacketTooBig(err):
		d.TooLarge++
	case errors.Is(err, syscall.ENOBUFS), errors.Is(err, syscall.ENOMEM):
		d.Busy++
	default:
		return false
	}
	return true
}

func (d *DatagramWriteDrops) Err() error {
	if d.Busy == 0 && d.TooLarge == 0 {
		return nil
	}
	return d
}

func DatagramWriteResult(err error) error {
	if err == nil {
		return nil
	}
	var drops DatagramWriteDrops
	if drops.Add(err) {
		return &drops
	}
	return err
}
