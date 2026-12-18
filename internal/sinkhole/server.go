package sinkhole

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Listeners are the sockets the sinkhole serves. They are opened before the
// sinkhole drops privileges (AC-8).
type Listeners struct {
	DNS net.PacketConn // UDP/53
	TCP net.Listener   // all TCP, redirected to 999
	UDP net.PacketConn // other UDP, redirected to 998
}

// Server answers and records traffic.
type Server struct {
	rec   *recorder
	alloc *allocator
	lim   Limits
	// origDst returns a TCP connection's destination before REDIRECT.
	origDst func(net.Conn) (netip.AddrPort, error)
}

// NewServer writes events to w.
func NewServer(w io.Writer, lim Limits) *Server {
	return &Server{rec: newRecorder(w, lim), alloc: newAllocator(lim.Names), lim: lim, origDst: originalDst}
}

// Ready records that setup finished and the listeners are open.
func (s *Server) Ready(detail string) { s.rec.write(Event{Proto: ProtoReady, Detail: detail}) }

// Error records a setup or serving error.
func (s *Server) Error(err error) { s.rec.write(Event{Proto: ProtoError, Detail: err.Error()}) }

// Serve runs until ctx is done, then closes the listeners.
func (s *Server) Serve(ctx context.Context, l Listeners) {
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); s.serveDNS(l.DNS) }()
	go func() { defer wg.Done(); s.serveTCP(ctx, l.TCP) }()
	go func() { defer wg.Done(); s.serveUDP(l.UDP) }()
	<-ctx.Done()
	l.DNS.Close()
	l.TCP.Close()
	l.UDP.Close()
	wg.Wait()
}

func (s *Server) serveDNS(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !s.rec.allow(ProtoDNS) {
			continue
		}
		msg := buf[:n]
		q, err := parseQuery(msg)
		if err != nil {
			s.rec.write(Event{Proto: ProtoDNS, BytesIn: n, PayloadHex: s.rec.payload(msg), Detail: err.Error()})
			continue
		}
		e := Event{Proto: ProtoDNS, Name: q.name, QType: qtypeName(q.qtype), BytesIn: n}
		var ip netip.Addr
		if q.qtype == 1 && q.qclass == 1 {
			var full bool
			ip, full = s.alloc.addr(q.name)
			e.OrigDst = ip.String() // the address handed out
			if full {
				e.Detail = "name table full; shared overflow address given"
			}
		}
		s.rec.write(e)
		pc.WriteTo(answer(msg, q, ip), from)
	}
}

func (s *Server) serveTCP(ctx context.Context, ln net.Listener) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			continue
		}
		if !s.rec.allow(ProtoTCP) {
			c.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handleTCP(c)
		}()
	}
}

func (s *Server) handleTCP(c net.Conn) {
	defer c.Close()
	e := Event{Proto: ProtoTCP}
	if ap, err := s.origDst(c); err == nil {
		e.OrigDst, e.OrigPort = ap.Addr().String(), int(ap.Port())
		e.Name = s.alloc.name(ap.Addr())
	} else {
		e.Detail = "original destination unknown: " + err.Error()
	}
	c.SetReadDeadline(time.Now().Add(s.lim.ConnTimeout))
	head := make([]byte, 0, s.lim.Payload)
	buf := make([]byte, 4096)
	total := 0
	for total < s.lim.ConnBytes {
		n, err := c.Read(buf)
		if n > 0 {
			if room := s.lim.Payload - len(head); room > 0 {
				head = append(head, buf[:min(n, room)]...)
			}
			total += n
		}
		if err != nil {
			break
		}
	}
	e.BytesIn = min(total, s.lim.ConnBytes)
	e.PayloadHex = s.rec.payload(head)
	s.rec.write(e)
}

func (s *Server) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65536)
	for {
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !s.rec.allow(ProtoUDP) {
			continue
		}
		s.rec.write(Event{Proto: ProtoUDP, BytesIn: n, PayloadHex: s.rec.payload(buf[:n]), Detail: "original destination not recovered for UDP (v0.1)"})
	}
}
