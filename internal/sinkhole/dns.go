package sinkhole

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

// DNS record types the log names; any other type is logged by number.
var qtypeNames = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}

func qtypeName(t uint16) string {
	if n, ok := qtypeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}

// errMalformed is any query the sinkhole won't answer.
var errMalformed = errors.New("malformed DNS query")

// query is the part of a DNS query the sinkhole needs.
type query struct {
	id, flags   uint16
	name        string // presentation form, lower case, non-hostname bytes as \DDD
	qtype       uint16
	qclass      uint16
	questionEnd int
}

// parseQuery reads a query with exactly one question and no name compression.
func parseQuery(b []byte) (query, error) {
	var q query
	if len(b) < 12 || len(b) > 512 {
		return q, errMalformed
	}
	q.id = binary.BigEndian.Uint16(b[0:])
	q.flags = binary.BigEndian.Uint16(b[2:])
	if q.flags&0x8000 != 0 || (q.flags>>11)&0xF != 0 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return q, errMalformed // a response, a non-QUERY opcode, or not one question
	}
	var sb strings.Builder
	i, total := 12, 0
	for {
		if i >= len(b) {
			return q, errMalformed
		}
		l := int(b[i])
		i++
		if l == 0 {
			break
		}
		if l > 63 || i+l > len(b) {
			return q, errMalformed // compression pointers (0xC0) land here too
		}
		total += l + 1
		if total > 255 {
			return q, errMalformed
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		for _, c := range b[i : i+l] {
			switch {
			case c >= 'A' && c <= 'Z':
				sb.WriteByte(c + 'a' - 'A')
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
				sb.WriteByte(c)
			default:
				fmt.Fprintf(&sb, "\\%03d", c)
			}
		}
		i += l
	}
	if i+4 > len(b) {
		return q, errMalformed
	}
	q.qtype = binary.BigEndian.Uint16(b[i:])
	q.qclass = binary.BigEndian.Uint16(b[i+2:])
	q.questionEnd = i + 4
	if sb.Len() == 0 {
		q.name = "."
	} else {
		q.name = sb.String()
	}
	return q, nil
}

// answer builds the response: one A record for A/IN queries, none otherwise.
func answer(req []byte, q query, addr netip.Addr) []byte {
	out := make([]byte, 0, q.questionEnd+16)
	out = binary.BigEndian.AppendUint16(out, q.id)
	// QR=1, opcode 0, AA=1, RD copied, RA=1, RCODE=0.
	out = binary.BigEndian.AppendUint16(out, 0x8000|0x0400|(q.flags&0x0100)|0x0080)
	out = binary.BigEndian.AppendUint16(out, 1)
	an := uint16(0)
	if q.qtype == 1 && q.qclass == 1 {
		an = 1
	}
	out = binary.BigEndian.AppendUint16(out, an)
	out = append(out, 0, 0, 0, 0) // NSCOUNT, ARCOUNT
	out = append(out, req[12:q.questionEnd]...)
	if an == 1 {
		a4 := addr.As4()
		out = append(out, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		out = append(out, a4[:]...)
	}
	return out
}

// Addresses come from 198.18.0.0/15 (RFC 2544): reserved, never routed, and
// not loopback, so the follow-up connection is redirected and logged.
var (
	poolFirst = netip.MustParseAddr("198.18.0.1")
	poolLast  = netip.MustParseAddr("198.19.255.254")
)

// allocator hands out one address per name and remembers the reverse mapping.
type allocator struct {
	mu     sync.Mutex
	next   netip.Addr
	max    int
	byName map[string]netip.Addr
	byAddr map[netip.Addr]string
}

func newAllocator(max int) *allocator {
	return &allocator{next: poolFirst, max: max, byName: map[string]netip.Addr{}, byAddr: map[netip.Addr]string{}}
}

// addr returns the address for name; full is true when the name table is
// full and the shared overflow address (poolLast) was returned.
func (a *allocator) addr(name string) (ip netip.Addr, full bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ip, ok := a.byName[name]; ok {
		return ip, false
	}
	if len(a.byName) >= a.max || a.next == poolLast {
		return poolLast, true
	}
	ip = a.next
	a.next = a.next.Next()
	a.byName[name] = ip
	a.byAddr[ip] = name
	return ip, false
}

func (a *allocator) name(ip netip.Addr) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.byAddr[ip]
}
