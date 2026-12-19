package sinkhole

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func dnsQuery(id uint16, name string, qtype uint16) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0) // RD, QDCOUNT=1
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, 1)
}

// Verifies: spec 004 AC-9
func TestParseAndAnswer(t *testing.T) {
	q, err := parseQuery(dnsQuery(7, "Phone-Home.example", 1))
	if err != nil || q.name != "phone-home.example" || q.qtype != 1 {
		t.Fatalf("parse: %+v %v", q, err)
	}
	ip := netip.MustParseAddr("198.18.0.9")
	resp := answer(dnsQuery(7, "Phone-Home.example", 1), q, ip)
	if binary.BigEndian.Uint16(resp[0:]) != 7 || resp[2]&0x80 == 0 || binary.BigEndian.Uint16(resp[6:]) != 1 {
		t.Fatalf("bad header % x", resp[:12])
	}
	if !bytes.HasSuffix(resp, []byte{198, 18, 0, 9}) {
		t.Fatalf("answer does not end with the address: % x", resp)
	}
	q6, _ := parseQuery(dnsQuery(8, "x.example", 28))
	if r := answer(dnsQuery(8, "x.example", 28), q6, netip.Addr{}); binary.BigEndian.Uint16(r[6:]) != 0 {
		t.Fatal("AAAA must get an empty answer")
	}
	// Non-hostname bytes are escaped, never passed through raw.
	q, err = parseQuery(dnsQuery(9, "a\x1b[31m.example", 1))
	if err != nil || q.name != `a\027\09131m.example` {
		t.Fatalf("escape: %q %v", q.name, err)
	}
}

// Verifies: spec 004 AC-9 (malformed input is refused, not crashed on)
func TestParseRefusals(t *testing.T) {
	good := dnsQuery(1, "a.example", 1)
	resp := append([]byte(nil), good...)
	resp[2] |= 0x80
	ptr := append(append([]byte(nil), good[:12]...), 0xC0, 0x0C, 0, 1, 0, 1)
	long := dnsQuery(1, strings.Repeat("a", 64)+".example", 1)
	two := append([]byte(nil), good...)
	two[5] = 2
	for name, b := range map[string][]byte{"short": good[:5], "response": resp, "pointer": ptr, "label>63": long, "two questions": two, "truncated": good[:len(good)-2]} {
		if _, err := parseQuery(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAllocator(t *testing.T) {
	a := newAllocator(2)
	x, _ := a.addr("x.example")
	y, _ := a.addr("y.example")
	x2, _ := a.addr("x.example")
	if x != x2 || x == y || x.String() != "198.18.0.1" || a.name(y) != "y.example" {
		t.Fatalf("x=%v y=%v x2=%v", x, y, x2)
	}
	if z, full := a.addr("z.example"); !full || z != poolLast {
		t.Fatalf("cap not applied: %v %v", z, full)
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.b.Bytes()...)
}

// Verifies: spec 004 AC-11
func TestRecorderCaps(t *testing.T) {
	var buf syncBuf
	r := newRecorder(&buf, Limits{TCP: 2, Payload: 4})
	for i := 0; i < 5; i++ {
		if r.allow(ProtoTCP) {
			r.write(Event{Proto: ProtoTCP, PayloadHex: r.payload([]byte("abcdefgh"))})
		}
	}
	out := buf.Bytes()
	if n := bytes.Count(out, []byte(`"proto":"tcp"`)); n != 2 {
		t.Fatalf("%d tcp records", n)
	}
	if n := bytes.Count(out, []byte(`"proto":"limit"`)); n != 1 {
		t.Fatalf("%d limit records", n)
	}
	if !bytes.Contains(out, []byte(`"payload_hex":"61626364"`)) {
		t.Fatalf("payload not capped: %s", out)
	}
}

// Verifies: spec 004 AC-12
func TestParseLog(t *testing.T) {
	ok := `{"ts":"2026-12-18T00:00:00Z","proto":"ready","bytes_in":0}` + "\n" + `{"ts":"2026-12-18T00:00:01Z","proto":"tcp","orig_dst":"203.0.113.7","orig_port":443,"bytes_in":3}` + "\n"
	ev, err := ParseLog([]byte(ok))
	if err != nil || len(ev) != 2 || ev[1].OrigPort != 443 {
		t.Fatalf("%v %v", ev, err)
	}
	for name, s := range map[string]string{
		"empty":         "",
		"no ready":      `{"ts":"2026-12-18T00:00:01Z","proto":"tcp","bytes_in":0}`,
		"unknown field": strings.Replace(ok, `"bytes_in":3`, `"bytes_in":3,"x":1`, 1),
		"unknown kind":  strings.Replace(ok, `"tcp"`, `"icmp"`, 1),
		"bad ts":        strings.Replace(ok, `2026-12-18T00:00:01Z`, `yesterday`, 1),
		"not json":      ok + "garbage\n",
	} {
		if _, err := ParseLog([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseLog(bytes.Repeat([]byte(" "), MaxLogBytes+1)); err == nil {
		t.Error("oversize log accepted")
	}
}

// Verifies: spec 004 AC-9, AC-10 on loopback without the nat rules.
func TestServerLoopback(t *testing.T) {
	dnsPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpPC, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	var buf syncBuf
	lim := DefaultLimits
	lim.ConnTimeout = 500 * time.Millisecond
	s := NewServer(&buf, lim)
	// Without REDIRECT there is no original destination; pretend the
	// connection was to the address handed out for the name.
	s.origDst = func(net.Conn) (netip.AddrPort, error) {
		return netip.AddrPortFrom(netip.MustParseAddr("198.18.0.1"), 443), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Serve(ctx, Listeners{DNS: dnsPC, TCP: ln, UDP: udpPC}); close(done) }()
	s.Ready("test")

	c, _ := net.Dial("udp4", dnsPC.LocalAddr().String())
	c.Write(dnsQuery(42, "phone-home.example", 1))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp := make([]byte, 512)
	n, err := c.Read(resp)
	if err != nil || !bytes.HasSuffix(resp[:n], []byte{198, 18, 0, 1}) {
		t.Fatalf("dns reply % x %v", resp[:n], err)
	}
	tc, _ := net.Dial("tcp4", ln.Addr().String())
	tc.Write([]byte("GET / HTTP/1.1\r\nHost: phone-home.example\r\n\r\n"))
	tc.(*net.TCPConn).CloseWrite()
	uc, _ := net.Dial("udp4", udpPC.LocalAddr().String())
	uc.Write([]byte("0123456789"))

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && bytes.Count(buf.Bytes(), []byte("\n")) < 4 {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	ev, err := ParseLog(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]Event{}
	for _, e := range ev {
		seen[e.Proto] = e
	}
	if d := seen[ProtoDNS]; d.Name != "phone-home.example" || d.QType != "A" || d.OrigDst != "198.18.0.1" {
		t.Errorf("dns event %+v", d)
	}
	if tcp := seen[ProtoTCP]; tcp.Name != "phone-home.example" || tcp.OrigPort != 443 || !strings.HasPrefix(tcp.PayloadHex, "474554") {
		t.Errorf("tcp event %+v", tcp)
	}
	if u := seen[ProtoUDP]; u.BytesIn != 10 {
		t.Errorf("udp event %+v", u)
	}
}
