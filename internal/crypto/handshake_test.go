package crypto

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/hamonn/ghostlink/internal/protocol"
)

type handshakeResult struct {
	sess *Session
	err  error
}

func randomPrologue(t *testing.T) []byte {
	t.Helper()
	p := make([]byte, PrologueSize)
	if _, err := rand.Read(p); err != nil {
		t.Fatal(err)
	}
	return p
}

// runPair performs a full XX handshake over net.Pipe framed by the real
// protocol package, exactly as the QUIC transport will.
func runPair(t *testing.T, ctx context.Context, initPrologue, respPrologue []byte) (alice, bob *Identity, ir, rr handshakeResult) {
	t.Helper()
	alice, bob = newTestIdentity(t), newTestIdentity(t)
	a, b := net.Pipe()
	ca := protocol.NewHandshakeConn(protocol.NewFrameReadWriter(a))
	cb := protocol.NewHandshakeConn(protocol.NewFrameReadWriter(b))
	t.Cleanup(func() { _ = ca.Close(); _ = cb.Close() })

	respc := make(chan handshakeResult, 1)
	go func() {
		s, err := Handshake(ctx, cb, RoleResponder, bob, respPrologue)
		respc <- handshakeResult{s, err}
	}()
	s, err := Handshake(ctx, ca, RoleInitiator, alice, initPrologue)
	ir = handshakeResult{s, err}

	select {
	case rr = <-respc:
	case <-time.After(5 * time.Second):
		t.Fatal("responder did not finish within 5s")
	}
	return alice, bob, ir, rr
}

func TestHandshakeXXCompletesAndAuthenticatesPeers(t *testing.T) {
	// Arrange
	prologue := randomPrologue(t)

	// Act
	alice, bob, ir, rr := runPair(t, context.Background(), prologue, prologue)

	// Assert
	if ir.err != nil || rr.err != nil {
		t.Fatalf("handshake errors: initiator=%v responder=%v", ir.err, rr.err)
	}
	if ir.sess.PeerStatic() != bob.NoisePublic {
		t.Fatal("initiator learned the wrong responder static key")
	}
	if rr.sess.PeerStatic() != alice.NoisePublic {
		t.Fatal("responder learned the wrong initiator static key")
	}
	if ir.sess.PeerNodeID() != bob.NodeID() || rr.sess.PeerNodeID() != alice.NodeID() {
		t.Fatal("PeerNodeID does not match the peer's NodeID")
	}
	if !bytes.Equal(ir.sess.HandshakeHash(), rr.sess.HandshakeHash()) {
		t.Fatal("handshake hashes differ between peers")
	}
	if len(ir.sess.HandshakeHash()) != 32 {
		t.Fatalf("handshake hash length = %d, want 32 (BLAKE2s)", len(ir.sess.HandshakeHash()))
	}
}

func TestHandshakeSASMatchesOnBothSides(t *testing.T) {
	prologue := randomPrologue(t)

	_, _, ir, rr := runPair(t, context.Background(), prologue, prologue)

	if ir.err != nil || rr.err != nil {
		t.Fatalf("handshake errors: initiator=%v responder=%v", ir.err, rr.err)
	}
	if ir.sess.SAS() != rr.sess.SAS() {
		t.Fatalf("SAS mismatch: initiator=%v responder=%v", ir.sess.SAS(), rr.sess.SAS())
	}
}

func TestHandshakeFailsWhenProloguesDiffer(t *testing.T) {
	// Arrange: a MITM terminating TLS separately on each side yields different
	// exporter keys, i.e. different prologues.
	initPrologue, respPrologue := randomPrologue(t), randomPrologue(t)

	// Act
	_, _, ir, rr := runPair(t, context.Background(), initPrologue, respPrologue)

	// Assert
	if !errors.Is(ir.err, ErrHandshakeFailed) {
		t.Fatalf("initiator error = %v, want ErrHandshakeFailed", ir.err)
	}
	if rr.err == nil {
		t.Fatal("responder completed a handshake with a mismatched prologue")
	}
	if ir.sess != nil || rr.sess != nil {
		t.Fatal("a session was returned despite the failed handshake")
	}
}

func TestHandshakeRejectsInvalidPrologueLength(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		_, err := Handshake(context.Background(), nopConn{}, RoleInitiator, newTestIdentity(t), make([]byte, n))

		if !errors.Is(err, ErrInvalidPrologue) {
			t.Errorf("prologue len %d: error = %v, want ErrInvalidPrologue", n, err)
		}
	}
}

func TestHandshakeRejectsInvalidRoleAndIdentity(t *testing.T) {
	p := make([]byte, PrologueSize)

	if _, err := Handshake(context.Background(), nopConn{}, Role(99), newTestIdentity(t), p); err == nil {
		t.Error("Handshake accepted an invalid role")
	}
	if _, err := Handshake(context.Background(), nopConn{}, RoleInitiator, nil, p); err == nil {
		t.Error("Handshake accepted a nil identity")
	}
}

func TestHandshakeAbortsWhenContextCancelled(t *testing.T) {
	// Arrange: the responder never answers.
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	conn := protocol.NewHandshakeConn(protocol.NewFrameReadWriter(a))
	go func() { _, _ = protocol.NewFrameReadWriter(b).ReadFrame() }() // swallow message 1
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	// Act
	start := time.Now()
	_, err := Handshake(ctx, conn, RoleInitiator, newTestIdentity(t), randomPrologue(t))

	// Assert
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Handshake() error = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Handshake() took %v to honour cancellation", elapsed)
	}
}

func TestHandshakeRejectsAlreadyCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := Handshake(ctx, nopConn{}, RoleInitiator, newTestIdentity(t), make([]byte, PrologueSize))

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Handshake() error = %v, want context.Canceled", err)
	}
}

func TestHandshakeRejectsOversizedMessage(t *testing.T) {
	conn := &scriptedConn{reads: [][]byte{make([]byte, 70_000)}}

	_, err := Handshake(context.Background(), conn, RoleResponder, newTestIdentity(t), make([]byte, PrologueSize))

	if !errors.Is(err, ErrHandshakeFailed) {
		t.Fatalf("Handshake() error = %v, want ErrHandshakeFailed", err)
	}
	if !conn.closed {
		t.Fatal("connection was not closed after a failed handshake")
	}
}

func TestSessionsExchangeEncryptedMessages(t *testing.T) {
	// Arrange
	prologue := randomPrologue(t)
	_, _, ir, rr := runPair(t, context.Background(), prologue, prologue)
	if ir.err != nil || rr.err != nil {
		t.Fatalf("handshake errors: %v / %v", ir.err, rr.err)
	}
	ad := []byte{0x01, 0x02}

	// Act
	ct1, err1 := ir.sess.Encrypt(ad, []byte("ping"))
	pt1, err2 := rr.sess.Decrypt(ad, ct1)
	ct2, err3 := rr.sess.Encrypt(ad, []byte("pong"))
	pt2, err4 := ir.sess.Decrypt(ad, ct2)

	// Assert
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		t.Fatalf("transport errors: %v", err)
	}
	if string(pt1) != "ping" || string(pt2) != "pong" {
		t.Fatalf("decrypted %q / %q, want ping / pong", pt1, pt2)
	}
	if bytes.Contains(ct1, []byte("ping")) {
		t.Fatal("ciphertext contains the plaintext")
	}
	if _, err := rr.sess.Decrypt([]byte("other ad"), ct1); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Decrypt() with wrong AD error = %v, want ErrDecryptFailed", err)
	}
}

// nopConn fails every I/O; used where Handshake must reject input up front.
type nopConn struct{}

func (nopConn) WriteMessage([]byte) error    { return errors.New("nopConn: write") }
func (nopConn) ReadMessage() ([]byte, error) { return nil, errors.New("nopConn: read") }
func (nopConn) Close() error                 { return nil }

// scriptedConn replays canned peer messages.
type scriptedConn struct {
	reads  [][]byte
	closed bool
}

func (s *scriptedConn) WriteMessage([]byte) error { return nil }
func (s *scriptedConn) ReadMessage() ([]byte, error) {
	if len(s.reads) == 0 {
		return nil, errors.New("scriptedConn: exhausted")
	}
	m := s.reads[0]
	s.reads = s.reads[1:]
	return m, nil
}
func (s *scriptedConn) Close() error { s.closed = true; return nil }
