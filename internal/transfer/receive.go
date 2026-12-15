package transfer

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/hamonn/ghostlink/internal/storage"
)

// Serve handles one inbound file stream from peer: an offer (to accept,
// resume, acknowledge or decline) or a sender's cancellation. It returns nil
// when the stream simply ends and ErrProtocol when the peer misbehaves.
func (s *Service) Serve(ctx context.Context, peer crypto.NodeID, conn Conn) error {
	var readers sync.WaitGroup
	defer readers.Wait() // runs after conn.Close below
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer conn.Close()

	// A stream that says nothing would hold one of the peer's few streams.
	silent := time.AfterFunc(s.cfg.FirstFrameTimeout, func() { _ = conn.Close() })
	fr, err := conn.ReadFrame()
	if !silent.Stop() || err != nil {
		return nil
	}
	switch fr.Type {
	case protocol.MsgFileCancel:
		var m protocol.FileCancel
		if err := decode(fr, protocol.MsgFileCancel, &m); err != nil {
			return err
		}
		s.senderCancelled(peer, m)
		return nil
	case protocol.MsgFileOffer:
		var m protocol.FileOffer
		if err := decode(fr, protocol.MsgFileOffer, &m); err != nil {
			return err
		}
		return s.handleOffer(ctx, peer, conn, m, &readers)
	}
	return fmt.Errorf("%w: unexpected %v on file stream", ErrProtocol, fr.Type)
}

// senderCancelled drops an unfinished transfer the sender abandoned. Records
// of finished, declined or failed transfers are ours and stay.
func (s *Service) senderCancelled(peer crypto.NodeID, m protocol.FileCancel) {
	tr, err := s.cfg.Store.Get(m.TransferID)
	if err != nil || tr.Peer != peer || tr.Direction != storage.Incoming || tr.State != storage.TransferActive {
		return
	}
	s.mu.Lock()
	if r := s.active[m.TransferID]; r != nil {
		// Its old stream may still be winding down: stop it and let the
		// receive path clean up, so no partial file is left behind.
		if !r.committed {
			r.senderCancelled = true
			r.cancel()
		}
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	if err := s.cfg.Downloads.RemovePart(tr.ID); err != nil {
		s.log.Warn("remove partial file", "err", err)
	}
	if err := s.cfg.Store.Delete(tr.ID); err != nil {
		s.log.Warn("delete cancelled transfer", "err", err)
	}
	tr.Reason = "cancelled by the sender"
	s.notify(EventCancelled, infoOf(tr, StateCancelled))
}

func (s *Service) handleOffer(ctx context.Context, peer crypto.NodeID, conn Conn, o protocol.FileOffer, readers *sync.WaitGroup) error {
	name, err := SafeName(o.Name)
	if err != nil {
		return ignoreWriteErr(decline(conn, o.TransferID, "unusable file name"))
	}
	tr, err := s.cfg.Store.Get(o.TransferID)
	switch {
	case err == nil:
		return s.reoffer(ctx, peer, conn, tr, o)
	case !errors.Is(err, storage.ErrNotFound):
		return err
	}
	tr = storage.Transfer{
		ID: o.TransferID, Peer: peer, Direction: storage.Incoming, Name: name,
		Size: o.Size, Hash: o.Hash, IsDir: o.IsDir, TempPath: partName(o.TransferID), UpdatedAt: s.cfg.Now(),
	}
	if !s.fits(tr.Size) {
		return ignoreWriteErr(decline(conn, tr.ID, "not enough free space on the receiver"))
	}
	accepted, reason, first := s.decide(ctx, conn, tr, readers)
	if !accepted {
		return s.refuse(conn, tr, reason)
	}
	return s.receive(ctx, conn, tr, first)
}

// reoffer answers an offer for a transfer we already have a record of.
func (s *Service) reoffer(ctx context.Context, peer crypto.NodeID, conn Conn, tr storage.Transfer, o protocol.FileOffer) error {
	switch {
	case tr.Peer != peer || tr.Direction != storage.Incoming:
		return ignoreWriteErr(decline(conn, o.TransferID, "transfer ID conflict"))
	case tr.Size != o.Size || tr.Hash != o.Hash || tr.IsDir != o.IsDir:
		return ignoreWriteErr(decline(conn, o.TransferID, "offer differs from the earlier one"))
	case tr.State == storage.TransferCompleted: // our reply was lost: confirm again
		return ignoreWriteErr(send(conn, protocol.MsgFileComplete, &protocol.FileComplete{TransferID: tr.ID, Hash: tr.Hash}))
	case tr.State != storage.TransferActive:
		reason := tr.Reason
		if reason == "" {
			reason = "cancelled"
		}
		return ignoreWriteErr(decline(conn, o.TransferID, reason))
	case !s.fits(tr.Size - tr.Offset):
		return ignoreWriteErr(decline(conn, tr.ID, "not enough free space on the receiver"))
	}
	return s.receive(ctx, conn, tr, nil)
}

// fits reports whether n more bytes fit in the downloads filesystem with
// freeSpaceReserve to spare. An unknown free space does not block.
func (s *Service) fits(n uint64) bool {
	free, err := s.cfg.FreeSpace(s.cfg.Downloads.Dir())
	if err != nil {
		s.log.Warn("cannot check free space", "err", err)
		return true
	}
	return free >= freeSpaceReserve && n <= free-freeSpaceReserve
}

const (
	reasonDeclined = "declined"
	reasonTooMany  = "too many pending offers"
)

// decide asks the user unless the peer is auto-accepted. While waiting it
// reads the stream, so a sender that gives up resolves the offer; that read
// is handed on as the first frame of the transfer.
func (s *Service) decide(ctx context.Context, conn Conn, tr storage.Transfer, readers *sync.WaitGroup) (bool, string, <-chan readResult) {
	if s.cfg.AutoAccept != nil && s.cfg.AutoAccept(tr.Peer) {
		return true, "", nil
	}
	o := &offer{info: infoOf(tr, StatePending), decide: make(chan bool, 1)}
	if reason := s.addPending(o); reason != "" {
		return false, reason, nil
	}
	defer s.removePending(tr.ID)
	s.notify(EventOffered, o.info)

	first := make(chan readResult, 1)
	readers.Go(func() {
		fr, err := conn.ReadFrame()
		first <- readResult{fr, err}
	})
	select {
	case ok := <-o.decide:
		if ok {
			return true, "", first
		}
		return false, reasonDeclined, nil
	case <-first: // the sender went away or spoke out of turn
		return false, "", nil
	case <-ctx.Done():
		return false, "", nil
	}
}

func (s *Service) addPending(o *offer) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending[o.info.ID] != nil || s.active[o.info.ID] != nil {
		return "offer already in progress"
	}
	n := 0
	for _, p := range s.pending {
		if p.info.Peer == o.info.Peer {
			n++
		}
	}
	if n >= maxPendingPerPeer {
		return reasonTooMany
	}
	s.pending[o.info.ID] = o
	return ""
}

func (s *Service) removePending(id protocol.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, id)
}

// refuse answers an offer that was not accepted. A user's decline is
// remembered so re-offers are declined without asking again.
func (s *Service) refuse(conn Conn, tr storage.Transfer, reason string) error {
	if reason == "" { // nobody to answer
		return nil
	}
	if reason == reasonDeclined {
		tr.Reason = "declined by the receiver"
		if err := s.endIncoming(tr, storage.TransferCancelled, tr.Reason); err != nil {
			s.log.Warn("record declined offer", "err", err)
		}
		s.notify(EventCancelled, infoOf(tr, StateCancelled))
	}
	return ignoreWriteErr(decline(conn, tr.ID, reason))
}

// receive writes the transfer's data from the resume point and verifies it.
func (s *Service) receive(ctx context.Context, conn Conn, tr storage.Transfer, first <-chan readResult) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r, busy := s.claimFor(tr.ID, tr.Peer, true, cancel)
	if r == nil {
		s.log.Debug("not receiving now", "peer", tr.Peer.String(), "reason", busy)
		return nil // closing the stream; the sender retries later
	}
	defer s.release(tr.ID)
	stop := context.AfterFunc(ctx, func() {
		if s.cancelledBy(r) == byUser { // tell the sender now, not on its next attempt
			_ = decline(conn, tr.ID, "cancelled by the receiver")
		}
		_ = conn.Close()
	})
	defer stop()

	f, off, err := s.cfg.Downloads.OpenPart(tr.ID, tr.Offset)
	if err != nil {
		return err
	}
	defer f.Close()
	tr.Offset, tr.State, tr.UpdatedAt = off, storage.TransferActive, s.cfg.Now()
	if err := s.cfg.Store.Put(tr); err != nil {
		return err
	}
	if err := send(conn, protocol.MsgFileAccept, &protocol.FileAccept{TransferID: tr.ID, Offset: off}); err != nil {
		return nil
	}
	s.notify(EventStarted, infoOf(tr, StateActive))

	rx := &receiver{s: s, ctx: ctx, run: r, conn: conn, f: f, tr: tr, saved: off, first: first}
	err = rx.loop()
	switch s.cancelledBy(r) {
	case byUser:
		_ = f.Close()
		if rmErr := s.cfg.Downloads.RemovePart(tr.ID); rmErr != nil {
			s.log.Warn("remove partial file", "err", rmErr)
		}
		rx.tr.Reason = "cancelled by the receiver"
		if err := s.endIncoming(rx.tr, storage.TransferCancelled, rx.tr.Reason); err != nil {
			return err
		}
		s.notify(EventCancelled, infoOf(rx.tr, StateCancelled))
		return nil
	case bySender:
		return rx.senderAborted()
	}
	return err
}

type canceller uint8

const (
	byNobody canceller = iota
	byUser
	bySender
)

// cancelledBy reports who cancelled a run; a committed run counts as not
// cancelled, since it is being saved.
func (s *Service) cancelledBy(r *running) canceller {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.committed:
		return byNobody
	case r.userCancelled:
		return byUser
	case r.senderCancelled:
		return bySender
	}
	return byNobody
}

type receiver struct {
	s     *Service
	ctx   context.Context
	run   *running
	conn  Conn
	f     *os.File
	tr    storage.Transfer
	saved uint64 // offset durably recorded
	first <-chan readResult
}

func (rx *receiver) next() (protocol.Frame, error) {
	if rx.first != nil {
		res := <-rx.first
		rx.first = nil
		return res.fr, res.err
	}
	return rx.conn.ReadFrame()
}

func (rx *receiver) loop() error {
	for {
		fr, err := rx.next()
		if err != nil {
			return rx.persist() // interrupted: keep progress for resume
		}
		switch fr.Type {
		case protocol.MsgFileChunk:
			if err := rx.chunk(fr); err != nil {
				return errors.Join(err, rx.persist())
			}
		case protocol.MsgFileComplete:
			return rx.complete(fr)
		case protocol.MsgFileCancel:
			return rx.senderAborted()
		default:
			return errors.Join(fmt.Errorf("%w: unexpected %v during transfer", ErrProtocol, fr.Type), rx.persist())
		}
	}
}

func (rx *receiver) chunk(fr protocol.Frame) error {
	var c protocol.FileChunk
	if err := decode(fr, protocol.MsgFileChunk, &c); err != nil {
		return err
	}
	n := uint64(len(c.Data))
	if c.TransferID != rx.tr.ID || c.Offset != rx.tr.Offset || n == 0 || n > rx.tr.Size-rx.tr.Offset {
		return fmt.Errorf("%w: chunk at %d (+%d) does not fit %d/%d", ErrProtocol, c.Offset, n, rx.tr.Offset, rx.tr.Size)
	}
	if _, err := rx.f.Write(c.Data); err != nil {
		return fmt.Errorf("transfer: write: %w", err)
	}
	rx.tr.Offset += n
	if rx.tr.Offset-rx.saved >= rx.s.cfg.PersistEvery {
		if err := rx.persist(); err != nil {
			return err
		}
		rx.s.notify(EventProgress, infoOf(rx.tr, StateActive))
	}
	return nil
}

// persist syncs the data and only then records the offset, so a resume
// never trusts bytes that might not be on disk.
func (rx *receiver) persist() error {
	if rx.tr.Offset == rx.saved {
		return nil
	}
	if err := rx.f.Sync(); err != nil {
		return fmt.Errorf("transfer: sync: %w", err)
	}
	rx.tr.UpdatedAt = rx.s.cfg.Now()
	if err := rx.s.cfg.Store.Put(rx.tr); err != nil {
		return fmt.Errorf("transfer: save progress: %w", err)
	}
	rx.saved = rx.tr.Offset
	return nil
}

// complete verifies and saves the data. If the node shuts down or the user
// cancels while hashing, it returns without a verdict; a later re-offer
// resumes at the end and completes then.
func (rx *receiver) complete(fr protocol.Frame) error {
	var m protocol.FileComplete
	if err := decode(fr, protocol.MsgFileComplete, &m); err != nil {
		return errors.Join(err, rx.persist())
	}
	if m.TransferID != rx.tr.ID || rx.tr.Offset != rx.tr.Size {
		return errors.Join(fmt.Errorf("%w: completion at %d/%d", ErrProtocol, rx.tr.Offset, rx.tr.Size), rx.persist())
	}
	if err := errors.Join(rx.persist(), rx.f.Close()); err != nil {
		return fmt.Errorf("transfer: finish write: %w", err)
	}
	hash, size, err := rx.s.cfg.Downloads.HashPart(rx.ctx, rx.tr.ID)
	if rx.ctx.Err() != nil {
		return nil
	}
	if err != nil {
		return err
	}
	if size != rx.tr.Size || hash != rx.tr.Hash || m.Hash != rx.tr.Hash {
		return rx.fail("hash mismatch: the data does not match the offer")
	}
	if !rx.s.commit(rx.run) {
		return nil // cancelled just before saving; receive cleans up
	}
	path, err := rx.save()
	if err != nil {
		if rx.ctx.Err() != nil {
			return nil // shutting down; the partial file and record stay for later
		}
		rx.s.log.Warn("could not save received transfer", "err", err)
		reason := "could not save the transfer"
		if errors.Is(err, ErrUnsafeArchive) {
			reason = "unsafe directory archive"
		}
		return rx.fail(reason)
	}
	if err := rx.s.endIncoming(rx.tr, storage.TransferCompleted, "already received"); err != nil {
		rx.s.log.Warn("record finished transfer", "err", err)
	}
	info := infoOf(rx.tr, StateActive)
	info.Path = path
	rx.s.notify(EventCompleted, info)
	return ignoreWriteErr(send(rx.conn, protocol.MsgFileComplete, &protocol.FileComplete{TransferID: rx.tr.ID, Hash: hash}))
}

// save moves a file into place or extracts a directory, capped by the
// space actually free.
func (rx *receiver) save() (string, error) {
	if !rx.tr.IsDir {
		return rx.s.cfg.Downloads.FinalizeFile(rx.tr.ID, rx.tr.Name)
	}
	limit := int64(math.MaxInt64)
	if free, err := rx.s.cfg.FreeSpace(rx.s.cfg.Downloads.Dir()); err == nil {
		limit = 0
		if free > freeSpaceReserve {
			limit = int64(min(free-freeSpaceReserve, math.MaxInt64))
		}
	}
	return rx.s.cfg.Downloads.FinalizeDir(rx.ctx, rx.tr.ID, rx.tr.Name, limit)
}

func (rx *receiver) fail(reason string) error {
	if err := rx.s.cfg.Downloads.RemovePart(rx.tr.ID); err != nil {
		rx.s.log.Warn("remove partial file", "err", err)
	}
	rx.tr.Reason = reason
	if err := rx.s.endIncoming(rx.tr, storage.TransferFailed, reason); err != nil {
		rx.s.log.Warn("record failed transfer", "err", err)
	}
	rx.s.notify(EventFailed, infoOf(rx.tr, StateFailed))
	return ignoreWriteErr(decline(rx.conn, rx.tr.ID, reason))
}

func (rx *receiver) senderAborted() error {
	_ = rx.f.Close()
	if err := rx.s.cfg.Downloads.RemovePart(rx.tr.ID); err != nil {
		return err
	}
	if err := rx.s.cfg.Store.Delete(rx.tr.ID); err != nil {
		return err
	}
	rx.tr.Reason = "cancelled by the sender"
	rx.s.notify(EventCancelled, infoOf(rx.tr, StateCancelled))
	return nil
}

// ignoreWriteErr discards the error of a final best-effort write: the
// stream may already be gone, and the outcome is recorded locally either
// way (the sender learns it on its next attempt).
func ignoreWriteErr(error) error { return nil }
