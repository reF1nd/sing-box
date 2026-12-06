package masque

import (
	std_bufio "bufio"
	"context"
	"errors"
	"io"
	"sync"

	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	upgradeToken       = "connect-ip"
	DefaultMTU         = 1280
	PacketHeadroom     = transportHTTP.CapsuleHeadroom
	QUICPacketOverhead = 51
	minimumLinkMTU     = 1280
	maxPacketSize      = 65535
)

type sessionHandler interface {
	handleAddressAssign(addresses []AssignedAddress) error
	handleAddressRequest(addresses []AssignedAddress) error
	handleRouteAdvertisement(routes []AddressRange) error
	handlePacket(buffer *buf.Buffer)
	handlePacketTooBig(buffer *buf.Buffer, mtu int)
}

type sessionOptions struct {
	omitCapsuleContextID   bool
	ignoreAddressCapsules  bool
	disableControlCapsules bool
}

type session struct {
	ctx                    context.Context
	cancel                 context.CancelCauseFunc
	stream                 io.ReadWriteCloser
	datagrams              transportHTTP.DatagramStream
	omitCapsuleContextID   bool
	reader                 *std_bufio.Reader
	handler                sessionHandler
	packetHeadroom         func() int
	ignoreAddressCapsules  bool
	disableControlCapsules bool
	stopClose              func() bool
	writeAccess            sync.Mutex
}

func newSession(ctx context.Context, stream io.ReadWriteCloser, handler sessionHandler, packetHeadroom func() int, options ...sessionOptions) *session {
	var opt sessionOptions
	if len(options) > 0 {
		opt = options[0]
	}
	sessionCtx, cancel := context.WithCancelCause(ctx)
	datagrams, _ := stream.(transportHTTP.DatagramStream)
	current := &session{
		ctx:                    sessionCtx,
		cancel:                 cancel,
		stream:                 stream,
		datagrams:              datagrams,
		omitCapsuleContextID:   opt.omitCapsuleContextID,
		reader:                 std_bufio.NewReader(stream),
		handler:                handler,
		packetHeadroom:         packetHeadroom,
		ignoreAddressCapsules:  opt.ignoreAddressCapsules,
		disableControlCapsules: opt.disableControlCapsules,
	}
	current.stopClose = context.AfterFunc(sessionCtx, func() {
		stream.Close()
	})
	return current
}

func (s *session) run() error {
	defer s.stopClose()
	var loops sync.WaitGroup
	if s.datagrams != nil {
		loops.Go(s.loopDatagram)
	}
	err := s.loopCapsule()
	s.cancel(err)
	s.stream.Close()
	loops.Wait()
	return context.Cause(s.ctx)
}

func (s *session) loopDatagram() {
	for {
		datagram, err := s.datagrams.ReceiveDatagram(s.ctx)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			s.cancel(err)
			return
		}
		contextID, contextLength, valid := transportHTTP.DecodeVarint(datagram)
		if !valid || contextID != 0 || len(datagram) == contextLength {
			continue
		}
		headroom := s.packetHeadroom()
		buffer := buf.NewSize(headroom + len(datagram) - contextLength)
		buffer.Resize(headroom, 0)
		common.Must1(buffer.Write(datagram[contextLength:]))
		s.handler.handlePacket(buffer)
	}
}

func (s *session) loopCapsule() error {
	for {
		capsuleType, _, err := transportHTTP.ReadVarint(s.reader)
		if err != nil {
			return err
		}
		length, _, err := transportHTTP.ReadVarint(s.reader)
		if err != nil {
			return err
		}
		if length > transportHTTP.MaxCapsuleLength {
			return E.New("capsule too large: ", length)
		}
		switch capsuleType {
		case transportHTTP.CapsuleTypeDatagram:
			err = s.readDatagramCapsule(int(length))
		case capsuleTypeAddressAssign, capsuleTypeAddressRequest:
			if s.disableControlCapsules || s.ignoreAddressCapsules {
				_, err = s.reader.Discard(int(length))
			} else {
				err = s.readControlCapsule(capsuleType, int(length))
			}
		case capsuleTypeRouteAdvertisement:
			if s.disableControlCapsules {
				_, err = s.reader.Discard(int(length))
			} else {
				err = s.readControlCapsule(capsuleType, int(length))
			}
		default:
			_, err = s.reader.Discard(int(length))
		}
		if err != nil {
			return err
		}
	}
}

func (s *session) readDatagramCapsule(length int) error {
	if !s.omitCapsuleContextID {
		contextID, contextLength, err := transportHTTP.ReadVarint(s.reader)
		if err != nil {
			return err
		}
		if contextLength > length {
			return E.New("malformed datagram capsule")
		}
		length -= contextLength
		if contextID != 0 {
			_, err = s.reader.Discard(length)
			return err
		}
	}
	if length == 0 || length > maxPacketSize {
		_, err := s.reader.Discard(length)
		return err
	}
	headroom := s.packetHeadroom()
	buffer := buf.NewSize(headroom + length)
	buffer.Resize(headroom, 0)
	_, err := buffer.ReadFullFrom(s.reader, length)
	if err != nil {
		buffer.Release()
		return err
	}
	s.handler.handlePacket(buffer)
	return nil
}

func (s *session) readControlCapsule(capsuleType uint64, length int) error {
	payload := make([]byte, length)
	_, err := io.ReadFull(s.reader, payload)
	if err != nil {
		return err
	}
	switch capsuleType {
	case capsuleTypeAddressAssign:
		addresses, parseErr := parseAddresses(payload)
		if parseErr != nil {
			return E.Cause(parseErr, "parse ADDRESS_ASSIGN capsule")
		}
		return s.handler.handleAddressAssign(addresses)
	case capsuleTypeAddressRequest:
		addresses, parseErr := parseAddresses(payload)
		if parseErr != nil {
			return E.Cause(parseErr, "parse ADDRESS_REQUEST capsule")
		}
		if len(addresses) == 0 {
			return E.New("empty ADDRESS_REQUEST capsule")
		}
		seenRequestIDs := make(map[uint64]struct{}, len(addresses))
		for _, address := range addresses {
			if address.RequestID == 0 {
				return E.New("ADDRESS_REQUEST capsule with zero request ID")
			}
			if _, duplicate := seenRequestIDs[address.RequestID]; duplicate {
				return E.New("ADDRESS_REQUEST capsule with duplicate request ID: ", address.RequestID)
			}
			seenRequestIDs[address.RequestID] = struct{}{}
		}
		return s.handler.handleAddressRequest(addresses)
	default:
		routes, parseErr := parseRoutes(payload)
		if parseErr != nil {
			return E.Cause(parseErr, "parse ROUTE_ADVERTISEMENT capsule")
		}
		return s.handler.handleRouteAdvertisement(routes)
	}
}

func (s *session) writeCapsule(capsule *buf.Buffer) error {
	defer capsule.Release()
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	_, err := s.stream.Write(capsule.Bytes())
	return err
}

func (s *session) writePackets(buffers []*buf.Buffer) error {
	return s.writePacketsFiltered(buffers, nil)
}

func (s *session) writePacketsFiltered(buffers []*buf.Buffer, allow func([]byte) bool) error {
	_, err := s.writePacketsFilteredCount(buffers, allow)
	return err
}

func (s *session) writePacketsFilteredCount(buffers []*buf.Buffer, allow func([]byte) bool) (int, error) {
	if len(buffers) == 0 {
		return 0, nil
	}
	if s.datagrams == nil {
		s.writeAccess.Lock()
		defer s.writeAccess.Unlock()
		capsules := buffers[:0]
		for _, buffer := range buffers {
			if allow != nil && !allow(buffer.Bytes()) {
				buffer.Release()
				continue
			}
			if !s.omitCapsuleContextID {
				buffer = transportHTTP.PrependContextID(buffer)
			}
			capsules = append(capsules, buffer)
		}
		if len(capsules) == 0 {
			return 0, nil
		}
		err := transportHTTP.WriteDatagramCapsules(s.stream, capsules)
		if err != nil {
			return 0, err
		}
		return len(capsules), nil
	}
	sent := 0
	capsules := buffers[:0]
	for i, buffer := range buffers {
		if allow != nil && !allow(buffer.Bytes()) {
			buffer.Release()
			continue
		}
		datagram := transportHTTP.PrependContextID(buffer)
		var err error
		if ipStream, ok := s.datagrams.(transportHTTP.IPDatagramStream); ok {
			err = ipStream.SendIPDatagram(datagram.Bytes())
		} else {
			err = s.datagrams.SendDatagram(datagram.Bytes())
		}
		var tooLarge *transportHTTP.DatagramTooLargeError
		switch {
		case err == nil:
			datagram.Release()
			sent++
			continue
		case errors.As(err, &tooLarge):
			mtu := tooLarge.MaxPayloadSize - 1
			if mtu >= minimumLinkMTU {
				datagram.Advance(1)
				s.handler.handlePacketTooBig(datagram, mtu)
				continue
			}
			err = E.Cause1(transportHTTP.ErrHTTP3Unavailable, E.New("QUIC connection is unable to carry ", minimumLinkMTU, " bytes packets"))
		case errors.Is(err, transportHTTP.ErrDatagramUnsupported):
			if s.omitCapsuleContextID {
				datagram.Advance(1)
			}
			capsules = append(capsules, datagram)
			continue
		}
		datagram.Release()
		buf.ReleaseMulti(capsules)
		buf.ReleaseMulti(buffers[i+1:])
		return sent, err
	}
	if len(capsules) == 0 {
		return sent, nil
	}
	s.writeAccess.Lock()
	defer s.writeAccess.Unlock()
	if allow != nil {
		filtered := capsules[:0]
		for _, datagram := range capsules {
			packet := datagram.Bytes()
			if !s.omitCapsuleContextID {
				if len(packet) <= 1 {
					datagram.Release()
					continue
				}
				packet = packet[1:]
			}
			if !allow(packet) {
				datagram.Release()
				continue
			}
			filtered = append(filtered, datagram)
		}
		capsules = filtered
		if len(capsules) == 0 {
			return sent, nil
		}
	}
	err := transportHTTP.WriteDatagramCapsules(s.stream, capsules)
	if err != nil {
		return sent, err
	}
	return sent + len(capsules), nil
}
