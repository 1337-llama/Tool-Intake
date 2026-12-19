package sinkhole

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// Ports the nat rules redirect to. All are below 1024, and the namespace's
// ip_unprivileged_port_start is 1024, so a capability-less subject in the
// same namespace can't bind them first (T-11).
const (
	PortDNS = 53
	PortUDP = 998
	PortTCP = 999
)

// Rules is the iptables-restore input for the shared namespace (§5.6).
const Rules = `*nat
:PREROUTING ACCEPT [0:0]
:INPUT ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
:POSTROUTING ACCEPT [0:0]
-A OUTPUT -d 127.0.0.0/8 -j RETURN
-A OUTPUT -p tcp -j REDIRECT --to-ports 999
-A OUTPUT -p udp --dport 53 -j REDIRECT --to-ports 53
-A OUTPUT -p udp -j REDIRECT --to-ports 998
COMMIT
`

// Tool paths in the intake-tools image; fixed, never looked up on PATH.
var (
	ipPath       = "/usr/sbin/ip"
	restorePath  = "/usr/sbin/iptables-restore"
	unprivileged = 65534
)

// Setup prepares the namespace, opens the listeners, and drops to an
// unprivileged user with no capabilities (AC-8). It must run as root with
// NET_ADMIN, NET_BIND_SERVICE, SETUID, and SETGID.
func Setup() (Listeners, error) {
	var l Listeners
	// "src 127.0.0.1" matters: without it the kernel picks 0.0.0.0 as the
	// source for off-host destinations, and UDP replies (DNS answers) then
	// miss the REDIRECT's conntrack entry and never reach the subject.
	if err := run(ipPath, nil, "route", "add", "default", "dev", "lo", "src", "127.0.0.1"); err != nil {
		return l, err
	}
	if err := run(restorePath, strings.NewReader(Rules)); err != nil {
		return l, err
	}
	for _, f := range []struct{ path, want string }{
		{"/proc/sys/net/ipv4/ip_unprivileged_port_start", "1024"},
		{"/proc/sys/net/ipv6/conf/all/disable_ipv6", "1"},
	} {
		// IPv6 may be absent from the kernel entirely, which is also fine.
		b, err := os.ReadFile(f.path)
		if err != nil && strings.Contains(f.path, "ipv6") && os.IsNotExist(err) {
			continue
		}
		if err != nil || strings.TrimSpace(string(b)) != f.want {
			return l, fmt.Errorf("sysctl %s is %q, want %s", f.path, strings.TrimSpace(string(b)), f.want)
		}
	}
	var err error
	if l.DNS, err = net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", PortDNS)); err != nil {
		return l, err
	}
	if l.UDP, err = net.ListenPacket("udp4", fmt.Sprintf("0.0.0.0:%d", PortUDP)); err != nil {
		return l, err
	}
	if l.TCP, err = net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", PortTCP)); err != nil {
		return l, err
	}
	if err := dropPrivileges(); err != nil {
		return l, err
	}
	return l, nil
}

func run(path string, stdin *strings.Reader, args ...string) error {
	cmd := exec.Command(path, args...)
	cmd.Env = []string{}
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", path, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

func dropPrivileges() error {
	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(unprivileged); err != nil {
		return fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(unprivileged); err != nil {
		return fmt.Errorf("setuid: %w", err)
	}
	// Leaving uid 0 clears the permitted and effective sets; check it.
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "CapEff:") || strings.HasPrefix(line, "CapPrm:") {
			if f := strings.Fields(line); len(f) != 2 || strings.Trim(f[1], "0") != "" {
				return fmt.Errorf("capabilities remain after dropping privileges: %s", line)
			}
		}
	}
	return nil
}
