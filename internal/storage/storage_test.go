package storage

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
)

// backends runs every contract test against each Store implementation.
func backends(t *testing.T) map[string]func(t *testing.T) *Store {
	t.Helper()
	return map[string]func(t *testing.T) *Store{
		"bolt": func(t *testing.T) *Store {
			s, err := Open(filepath.Join(t.TempDir(), "ghostlink.db"))
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
		"bolt-ephemeral-chat": func(t *testing.T) *Store {
			s, err := Open(filepath.Join(t.TempDir(), "ghostlink.db"), WithEphemeralChat())
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
		"memory": func(t *testing.T) *Store {
			s := OpenMemory()
			t.Cleanup(func() { _ = s.Close() })
			return s
		},
	}
}

var (
	t0    = time.Date(2026, 11, 21, 12, 0, 0, 123456789, time.UTC)
	keyA  = [crypto.KeySize]byte{0xA1, 0x01}
	keyB  = [crypto.KeySize]byte{0xB2, 0x01}
	peerA = crypto.NodeIDFromPublicKey(keyA)
	peerB = crypto.NodeIDFromPublicKey(keyB)
)

var keysByID = map[crypto.NodeID][crypto.KeySize]byte{peerA: keyA, peerB: keyB}

func samplePeer(id crypto.NodeID) Peer {
	return Peer{
		NodeID:     id,
		PublicKey:  keysByID[id],
		Alias:      "laptop",
		VerifiedAt: t0,
		LastSeen:   t0.Add(time.Minute),
		Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("192.168.1.7:4242")},
	}
}

func assertPeerEqual(t *testing.T, got, want Peer) {
	t.Helper()
	if got.NodeID != want.NodeID || got.PublicKey != want.PublicKey || got.Alias != want.Alias ||
		!got.VerifiedAt.Equal(want.VerifiedAt) || !got.LastSeen.Equal(want.LastSeen) ||
		len(got.Endpoints) != len(want.Endpoints) {
		t.Fatalf("peer mismatch:\n got  %+v\n want %+v", got, want)
	}
	for i := range got.Endpoints {
		if got.Endpoints[i] != want.Endpoints[i] {
			t.Fatalf("endpoint %d = %v, want %v", i, got.Endpoints[i], want.Endpoints[i])
		}
	}
}

func TestPeerStoreContract(t *testing.T) {
	for name, open := range backends(t) {
		t.Run(name, func(t *testing.T) {
			s := open(t)

			t.Run("get missing", func(t *testing.T) {
				if _, err := s.Peers.Get(peerA); !errors.Is(err, ErrNotFound) {
					t.Fatalf("Get() error = %v, want ErrNotFound", err)
				}
			})
			t.Run("put get list", func(t *testing.T) {
				want := samplePeer(peerA)
				if err := s.Peers.Put(want); err != nil {
					t.Fatalf("Put() error = %v", err)
				}
				if err := s.Peers.Put(samplePeer(peerB)); err != nil {
					t.Fatal(err)
				}

				got, err := s.Peers.Get(peerA)
				if err != nil {
					t.Fatalf("Get() error = %v", err)
				}
				assertPeerEqual(t, got, want)
				all, err := s.Peers.List()
				if err != nil || len(all) != 2 {
					t.Fatalf("List() = %d peers, %v; want 2", len(all), err)
				}
			})
			t.Run("returned peer is a copy", func(t *testing.T) {
				got, _ := s.Peers.Get(peerA)
				got.Endpoints[0] = netip.MustParseAddrPort("10.9.9.9:1")
				again, _ := s.Peers.Get(peerA)
				if again.Endpoints[0] == got.Endpoints[0] {
					t.Fatal("mutating a returned peer changed the stored peer")
				}
			})
			t.Run("touch merges endpoints and updates last seen", func(t *testing.T) {
				later := t0.Add(time.Hour)
				ep := netip.MustParseAddrPort("10.0.0.5:4242")
				dup := netip.MustParseAddrPort("192.168.1.7:4242")

				if err := s.Peers.Touch(peerA, later, []netip.AddrPort{ep, dup}); err != nil {
					t.Fatalf("Touch() error = %v", err)
				}

				got, _ := s.Peers.Get(peerA)
				if !got.LastSeen.Equal(later) {
					t.Fatalf("LastSeen = %v, want %v", got.LastSeen, later)
				}
				if len(got.Endpoints) != 2 || got.Endpoints[0] != ep {
					t.Fatalf("Endpoints = %v, want newest first without duplicates", got.Endpoints)
				}
			})
			t.Run("touch caps endpoints", func(t *testing.T) {
				many := make([]netip.AddrPort, MaxEndpoints+5)
				for i := range many {
					many[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 1, 0, byte(i + 1)}), 1)
				}
				if err := s.Peers.Touch(peerA, t0, many); err != nil {
					t.Fatal(err)
				}
				got, _ := s.Peers.Get(peerA)
				if len(got.Endpoints) != MaxEndpoints {
					t.Fatalf("len(Endpoints) = %d, want %d", len(got.Endpoints), MaxEndpoints)
				}
			})
			t.Run("touch missing peer", func(t *testing.T) {
				if err := s.Peers.Touch(crypto.NodeID{0xEE}, t0, nil); !errors.Is(err, ErrNotFound) {
					t.Fatalf("Touch() error = %v, want ErrNotFound", err)
				}
			})
			t.Run("delete", func(t *testing.T) {
				if err := s.Peers.Delete(peerB); err != nil {
					t.Fatalf("Delete() error = %v", err)
				}
				if _, err := s.Peers.Get(peerB); !errors.Is(err, ErrNotFound) {
					t.Fatalf("Get() after Delete error = %v, want ErrNotFound", err)
				}
			})
		})
	}
}

func TestPeerStoreRejectsInconsistentPeer(t *testing.T) {
	for name, open := range backends(t) {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			mismatched := samplePeer(peerA)
			mismatched.NodeID = peerB

			if err := s.Peers.Put(Peer{}); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Put(zero peer) error = %v, want ErrInvalid", err)
			}
			if err := s.Peers.Put(mismatched); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Put(NodeID not derived from key) error = %v, want ErrInvalid", err)
			}
		})
	}
}

func chatMsg(peer crypto.NodeID, idByte byte, at time.Time, text string) ChatMessage {
	return ChatMessage{
		ID:        protocol.ID{idByte},
		Peer:      peer,
		Direction: Outgoing,
		Text:      text,
		SentAt:    at,
		Status:    StatusPending,
	}
}

func TestChatStoreContract(t *testing.T) {
	for name, open := range backends(t) {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			for i := range 5 {
				if err := s.Chat.Append(chatMsg(peerA, byte(i+1), t0.Add(time.Duration(i)*time.Second), "a")); err != nil {
					t.Fatalf("Append() error = %v", err)
				}
			}
			if err := s.Chat.Append(chatMsg(peerB, 0x99, t0, "b")); err != nil {
				t.Fatal(err)
			}

			t.Run("history is chronological and per peer", func(t *testing.T) {
				got, err := s.Chat.History(peerA, time.Time{}, 0)
				if err != nil {
					t.Fatalf("History() error = %v", err)
				}
				if len(got) != 5 {
					t.Fatalf("History() returned %d messages, want 5", len(got))
				}
				for i := 1; i < len(got); i++ {
					if !got[i-1].SentAt.Before(got[i].SentAt) {
						t.Fatal("History() is not in chronological order")
					}
				}
			})
			t.Run("history pages backwards from before", func(t *testing.T) {
				got, err := s.Chat.History(peerA, t0.Add(4*time.Second), 2)
				if err != nil {
					t.Fatal(err)
				}
				if len(got) != 2 || got[0].ID != (protocol.ID{3}) || got[1].ID != (protocol.ID{4}) {
					t.Fatalf("History(before=4s, limit=2) = %v, want IDs 3,4", ids(got))
				}
			})
			t.Run("update status", func(t *testing.T) {
				if changed, err := s.Chat.UpdateStatus(peerA, protocol.ID{2}, StatusDelivered); err != nil || !changed {
					t.Fatalf("UpdateStatus() = %v, %v; want true, nil", changed, err)
				}
				got, _ := s.Chat.History(peerA, time.Time{}, 0)
				if got[1].Status != StatusDelivered {
					t.Fatalf("status = %v, want Delivered", got[1].Status)
				}
			})
			t.Run("update status of unknown message", func(t *testing.T) {
				if _, err := s.Chat.UpdateStatus(peerA, protocol.ID{0x77}, StatusSent); !errors.Is(err, ErrNotFound) {
					t.Fatalf("UpdateStatus() error = %v, want ErrNotFound", err)
				}
			})
			t.Run("duplicate id rejected", func(t *testing.T) {
				err := s.Chat.Append(chatMsg(peerA, 1, t0.Add(time.Hour), "dup"))
				if !errors.Is(err, ErrExists) {
					t.Fatalf("Append(duplicate) error = %v, want ErrExists", err)
				}
			})
			t.Run("invalid message rejected", func(t *testing.T) {
				if err := s.Chat.Append(ChatMessage{Peer: peerA, SentAt: t0}); !errors.Is(err, ErrInvalid) {
					t.Fatalf("Append(zero id) error = %v, want ErrInvalid", err)
				}
			})
		})
	}
}

func ids(msgs []ChatMessage) []protocol.ID {
	out := make([]protocol.ID, len(msgs))
	for i, m := range msgs {
		out[i] = m.ID
	}
	return out
}

func TestTransferStoreContract(t *testing.T) {
	for name, open := range backends(t) {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			want := Transfer{
				ID:        protocol.ID{0x42},
				Peer:      peerA,
				Direction: Incoming,
				Name:      "video.mkv",
				Size:      1 << 30,
				Offset:    4 << 20,
				Hash:      protocol.Hash{0xCC},
				TempPath:  "/tmp/ghostlink/video.mkv.part",
				UpdatedAt: t0,
				IsDir:     true,
				State:     TransferFailed,
				Reason:    "hash mismatch",
			}

			if err := s.Transfers.Put(want); err != nil {
				t.Fatalf("Put() error = %v", err)
			}
			got, err := s.Transfers.Get(want.ID)
			if err != nil {
				t.Fatalf("Get() error = %v", err)
			}
			if got.Name != want.Name || got.Offset != want.Offset || got.Hash != want.Hash || !got.UpdatedAt.Equal(want.UpdatedAt) ||
				got.IsDir != want.IsDir || got.State != want.State || got.Reason != want.Reason {
				t.Fatalf("Get() = %+v, want %+v", got, want)
			}
			all, err := s.Transfers.List()
			if err != nil || len(all) != 1 {
				t.Fatalf("List() = %d, %v; want 1", len(all), err)
			}
			if err := s.Transfers.Delete(want.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Transfers.Get(want.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("Get() after Delete error = %v, want ErrNotFound", err)
			}
			if err := s.Transfers.Put(Transfer{}); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Put(zero) error = %v, want ErrInvalid", err)
			}
			bad := want
			bad.State = TransferState(99)
			if err := s.Transfers.Put(bad); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Put(bad state) error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestBoltPersistsAcrossReopen(t *testing.T) {
	// Arrange
	path := filepath.Join(t.TempDir(), "ghostlink.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Peers.Put(samplePeer(peerA)); err != nil {
		t.Fatal(err)
	}
	if err := s.Chat.Append(chatMsg(peerA, 1, t0, "persisted")); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Act
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	// Assert
	if _, err := s2.Peers.Get(peerA); err != nil {
		t.Fatalf("peer lost across reopen: %v", err)
	}
	if h, _ := s2.Chat.History(peerA, time.Time{}, 0); len(h) != 1 {
		t.Fatalf("chat history lost across reopen: %d messages", len(h))
	}
}

func TestEphemeralChatNeverTouchesDisk(t *testing.T) {
	// Arrange
	path := filepath.Join(t.TempDir(), "ghostlink.db")
	secret := "the-launch-code-is-0000"
	s, err := Open(path, WithEphemeralChat())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Peers.Put(samplePeer(peerA)); err != nil {
		t.Fatal(err)
	}

	// Act
	if err := s.Chat.Append(chatMsg(peerA, 1, t0, secret)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Assert
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(secret)) {
		t.Fatal("ephemeral chat text was written to the database file")
	}
	s2, err := Open(path, WithEphemeralChat())
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if _, err := s2.Peers.Get(peerA); err != nil {
		t.Fatal("trusted peers must still persist in ephemeral-chat mode")
	}
}

func TestOpenCreatesOwnerOnlyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions are not enforced on Windows")
	}
	path := filepath.Join(t.TempDir(), "nested", "ghostlink.db")

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("db mode = %o, want 600", perm)
	}
}

func TestOpenFailsFastWhenDatabaseIsLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ghostlink.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	start := time.Now()
	_, err = Open(path, withLockTimeout(100*time.Millisecond))

	if !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open() error = %v, want ErrLocked", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("second Open() did not honour the lock timeout")
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	s := OpenMemory()

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
}

func TestChatStatusIsMonotonicAndOutgoingOnly(t *testing.T) {
	for name, open := range backends(t) {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			out := chatMsg(peerA, 1, t0, "out")
			in := chatMsg(peerA, 2, t0.Add(time.Second), "in")
			in.Direction, in.Status = Incoming, StatusDelivered
			for _, m := range []ChatMessage{out, in} {
				if err := s.Chat.Append(m); err != nil {
					t.Fatal(err)
				}
			}

			steps := []struct {
				name        string
				id          byte
				status      ChatStatus
				wantChanged bool
				wantErr     error
			}{
				{"pending to sent", 1, StatusSent, true, nil},
				{"sent again", 1, StatusSent, false, nil},
				{"sent to delivered", 1, StatusDelivered, true, nil},
				{"delivered back to sent", 1, StatusSent, false, nil},
				{"delivered again", 1, StatusDelivered, false, nil},
				{"incoming message", 2, StatusSent, false, ErrNotFound},
			}
			for _, st := range steps {
				changed, err := s.Chat.UpdateStatus(peerA, protocol.ID{st.id}, st.status)
				if changed != st.wantChanged || !errors.Is(err, st.wantErr) {
					t.Errorf("%s: UpdateStatus() = %v, %v; want %v, %v", st.name, changed, err, st.wantChanged, st.wantErr)
				}
			}
			got, _ := s.Chat.History(peerA, time.Time{}, 0)
			if got[0].Status != StatusDelivered || got[1].Status != StatusDelivered {
				t.Errorf("final statuses = %v, %v", got[0].Status, got[1].Status)
			}
		})
	}
}

func TestChatUndeliveredIgnoresHistoryDepth(t *testing.T) {
	for name, open := range backends(t) {
		t.Run(name, func(t *testing.T) {
			s := open(t)
			old := chatMsg(peerA, 1, t0, "queued long ago")
			if err := s.Chat.Append(old); err != nil {
				t.Fatal(err)
			}
			// Bury it under more than a page of later traffic in both directions.
			for i := range MaxHistory + 10 {
				m := chatMsg(peerA, 0, t0.Add(time.Duration(i+1)*time.Millisecond), "chatter")
				m.ID = protocol.ID{0xee, byte(i >> 8), byte(i)}
				if i%2 == 0 {
					m.Direction, m.Status = Incoming, StatusDelivered
				} else {
					m.Status = StatusDelivered
				}
				if err := s.Chat.Append(m); err != nil {
					t.Fatal(err)
				}
			}
			sent := chatMsg(peerA, 3, t0.Add(time.Hour), "sent, unacked")
			sent.Status = StatusSent
			if err := s.Chat.Append(sent); err != nil {
				t.Fatal(err)
			}
			if err := s.Chat.Append(chatMsg(peerB, 4, t0, "other peer")); err != nil {
				t.Fatal(err)
			}

			got, err := s.Chat.Undelivered(peerA)
			if err != nil {
				t.Fatalf("Undelivered() error = %v", err)
			}
			if len(got) != 2 || got[0].ID != old.ID || got[1].ID != sent.ID {
				t.Fatalf("Undelivered() = %v, want [old, sent]", ids(got))
			}

			if _, err := s.Chat.UpdateStatus(peerA, old.ID, StatusDelivered); err != nil {
				t.Fatal(err)
			}
			got, _ = s.Chat.Undelivered(peerA)
			if len(got) != 1 || got[0].ID != sent.ID {
				t.Fatalf("Undelivered() after delivery = %v, want [sent]", ids(got))
			}
		})
	}
}
