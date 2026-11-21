package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// quicPair dials a raw QUIC connection between two loopback sockets.
func quicPair(t *testing.T, serverTLS, clientTLS *tls.Config) (srv, cli *quic.Conn, dialErr error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srvTr, cliTr := loopbackTransport(t), loopbackTransport(t)
	ln, err := srvTr.Listen(serverTLS, quicConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan *quic.Conn, 1)
	go func() {
		c, err := ln.Accept(ctx)
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- c
	}()

	cli, dialErr = cliTr.Dial(ctx, ln.Addr(), clientTLS, quicConfig())
	if dialErr != nil {
		cancel()
		<-accepted
		return nil, nil, dialErr
	}
	t.Cleanup(func() { _ = cli.CloseWithError(0, "") })
	srv = <-accepted
	if srv == nil {
		t.Fatal("server did not accept the connection")
	}
	t.Cleanup(func() { _ = srv.CloseWithError(0, "") })
	return srv, cli, nil
}

func TestExportBindingMatchesOnBothEndsOfQUIC(t *testing.T) {
	// Arrange
	serverTLS, clientTLS, err := newTLSConfigs()
	if err != nil {
		t.Fatalf("newTLSConfigs() error = %v", err)
	}
	srv, cli, err := quicPair(t, serverTLS, clientTLS)
	if err != nil {
		t.Fatalf("dial error = %v", err)
	}

	// Act
	sb, errS := exportBinding(srv.ConnectionState().TLS)
	cb, errC := exportBinding(cli.ConnectionState().TLS)

	// Assert
	if errS != nil || errC != nil {
		t.Fatalf("exportBinding errors: server=%v client=%v", errS, errC)
	}
	if len(sb) != bindingSize || !bytes.Equal(sb, cb) {
		t.Fatalf("binding mismatch: server=%x client=%x", sb, cb)
	}
	if v := cli.ConnectionState().TLS.Version; v != tls.VersionTLS13 {
		t.Fatalf("TLS version = %#x, want TLS 1.3", v)
	}
}

func TestExportBindingDiffersPerConnection(t *testing.T) {
	serverTLS, clientTLS, _ := newTLSConfigs()
	_, c1, err1 := quicPair(t, serverTLS, clientTLS)
	_, c2, err2 := quicPair(t, serverTLS, clientTLS)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}

	b1, _ := exportBinding(c1.ConnectionState().TLS)
	b2, _ := exportBinding(c2.ConnectionState().TLS)

	if bytes.Equal(b1, b2) {
		t.Fatal("two connections share a channel binding")
	}
}

func TestQUICRejectsForeignALPN(t *testing.T) {
	serverTLS, clientTLS, _ := newTLSConfigs()
	foreign := clientTLS.Clone()
	foreign.NextProtos = []string{"h3"}

	_, _, err := quicPair(t, serverTLS, foreign)

	if err == nil {
		t.Fatal("handshake succeeded with a foreign ALPN")
	}
}

func TestExportBindingRejectsNonTLS13(t *testing.T) {
	if _, err := exportBinding(tls.ConnectionState{Version: tls.VersionTLS12}); err == nil {
		t.Fatal("exportBinding accepted a TLS 1.2 connection state")
	}
}

func TestQUICConfigMatchesSpec(t *testing.T) {
	c := quicConfig()

	if c.KeepAlivePeriod != 15*time.Second {
		t.Errorf("KeepAlivePeriod = %v, want 15s", c.KeepAlivePeriod)
	}
	if c.MaxIncomingUniStreams >= 0 {
		t.Errorf("unidirectional streams must be disabled, got %d", c.MaxIncomingUniStreams)
	}
}

// loopbackTransport owns its UDP socket so cleanup is deterministic.
func loopbackTransport(t *testing.T) *quic.Transport {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udp}
	t.Cleanup(func() {
		_ = tr.Close()
		_ = udp.Close()
	})
	return tr
}
