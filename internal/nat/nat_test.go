package nat

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

var mapped = netip.MustParseAddrPort("203.0.113.5:40000")

// fakeSTUN answers Binding requests with a fixed mapped address.
func fakeSTUN(t *testing.T) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if req.Decode() != nil || req.Type != stun.BindingRequest {
				continue
			}
			resp, err := stun.Build(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess,
				&stun.XORMappedAddress{IP: mapped.Addr().AsSlice(), Port: int(mapped.Port())})
			if err != nil {
				continue
			}
			_, _ = conn.WriteToUDP(resp.Raw, from)
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); <-done })
	return netip.MustParseAddrPort(conn.LocalAddr().String())
}

// silentServer receives packets and never answers.
func silentServer(t *testing.T) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return netip.MustParseAddrPort(conn.LocalAddr().String())
}

// client returns a Client on a real UDP socket, with its reader feeding Handle.
func client(t *testing.T) (*Client, *net.UDPConn) {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(conn)
	c.timeout = 200 * time.Millisecond
	var wg sync.WaitGroup
	wg.Go(func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			c.Handle(buf[:n], from)
		}
	})
	t.Cleanup(func() { _ = conn.Close(); wg.Wait() })
	return c, conn
}

func TestDiscoverReturnsTheMappedAddress(t *testing.T) {
	c, _ := client(t)

	got, err := c.Discover(context.Background(), []string{fakeSTUN(t).String()})

	if err != nil || got != mapped {
		t.Fatalf("Discover() = %v, %v; want %v", got, err, mapped)
	}
}

func TestDiscoverFallsThroughToTheNextServer(t *testing.T) {
	c, _ := client(t)

	got, err := c.Discover(context.Background(), []string{"not a server", silentServer(t).String(), fakeSTUN(t).String()})

	if err != nil || got != mapped {
		t.Fatalf("Discover() = %v, %v; want %v", got, err, mapped)
	}
}

func TestDiscoverFailsWhenNoServerAnswers(t *testing.T) {
	c, _ := client(t)

	_, err := c.Discover(context.Background(), []string{silentServer(t).String()})
	if !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("Discover(silent) error = %v, want ErrNoAnswer", err)
	}
	if _, err := c.Discover(context.Background(), nil); !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("Discover(none) error = %v, want ErrNoAnswer", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Discover(ctx, []string{fakeSTUN(t).String()}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Discover(cancelled) error = %v, want context.Canceled", err)
	}
}

func TestHandleIgnoresForeignPackets(t *testing.T) {
	c, _ := client(t)
	from := netip.MustParseAddrPort("198.51.100.1:3478")
	unsolicited, _ := stun.Build(stun.TransactionID, stun.BindingSuccess,
		&stun.XORMappedAddress{IP: net.IPv4(1, 2, 3, 4), Port: 5})

	for _, pkt := range [][]byte{nil, []byte("hello"), unsolicited.Raw} {
		if c.Handle(pkt, from) {
			t.Errorf("Handle(%q) claimed a packet it did not ask for", pkt)
		}
	}
}

func TestPunchSendsAPacketPeersIgnore(t *testing.T) {
	recv, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer recv.Close()
	c, conn := client(t)

	if err := Punch(conn, netip.MustParseAddrPort(recv.LocalAddr().String())); err != nil {
		t.Fatalf("Punch() error = %v", err)
	}
	buf := make([]byte, 1500)
	_ = recv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := recv.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("punch packet not received: %v", err)
	}
	if !stun.IsMessage(buf[:n]) || buf[0]&0xc0 != 0 {
		t.Fatalf("punch packet is not a STUN message QUIC would ignore: %x", buf[:n])
	}
	if c.Handle(buf[:n], netip.MustParseAddrPort("127.0.0.1:1")) {
		t.Error("a received punch was taken as a STUN answer")
	}
}

func TestRoutable(t *testing.T) {
	for addr, want := range map[string]bool{
		"203.0.113.5:1": true, "8.8.8.8:53": true, "[2001:db8::1]:1": true,
		"192.168.1.2:1": false, "10.0.0.1:1": false, "127.0.0.1:1": false,
		"169.254.1.1:1": false, "[fe80::1]:1": false, "0.0.0.0:1": false,
		"100.64.1.1:1": false, "240.0.0.1:1": false, "198.18.0.1:1": false, "8.8.8.255:1": false,
	} {
		if got := Routable(netip.MustParseAddrPort(addr)); got != want {
			t.Errorf("Routable(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestResolveServerNames(t *testing.T) {
	ctx := context.Background()
	if got, err := resolve(ctx, "localhost:3478"); err != nil || got.Port() != 3478 || !got.Addr().IsLoopback() {
		t.Errorf("resolve(localhost) = %v, %v", got, err)
	}
	for _, bad := range []string{"localhost:http-ish", "localhost:99999", "no-port"} {
		if _, err := resolve(ctx, bad); err == nil {
			t.Errorf("resolve(%q) succeeded", bad)
		}
	}
}

func TestHandleRequiresTheQueriedServer(t *testing.T) {
	c := NewClient(&discard{})
	server := netip.MustParseAddrPort("198.51.100.1:3478")
	req, _ := stun.Build(stun.TransactionID, stun.BindingRequest)
	answer := make(chan netip.AddrPort, 1)
	c.waiting[req.TransactionID] = pending{server: server, answer: answer}
	resp, _ := stun.Build(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess,
		&stun.XORMappedAddress{IP: net.IPv4(203, 0, 113, 5), Port: 4000})

	if c.Handle(resp.Raw, netip.MustParseAddrPort("198.51.100.66:3478")) {
		t.Fatal("answer from another host accepted")
	}
	if !c.Handle(resp.Raw, server) {
		t.Fatal("answer from the queried server rejected")
	}
}

type discard struct{}

func (*discard) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }
