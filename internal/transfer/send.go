package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/hamonn/ghostlink/internal/storage"
)

// Run offers peer's stored outgoing transfers over streams from open until
// ctx ends (the session closes), retrying ones that were interrupted. Each
// transfer runs in its own stream.
func (s *Service) Run(ctx context.Context, peer crypto.NodeID, open Opener) {
	wake := s.register(peer)
	defer s.unregister(peer, wake)
	tick := time.NewTicker(s.cfg.RetryInterval)
	defer tick.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		s.startOutgoing(ctx, peer, open, &wg)
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-tick.C:
		}
	}
}

func (s *Service) startOutgoing(ctx context.Context, peer crypto.NodeID, open Opener, wg *sync.WaitGroup) {
	all, err := s.cfg.Store.List()
	if err != nil {
		s.log.Warn("list transfers", "err", err)
		return
	}
	for _, tr := range all {
		if tr.Peer != peer || tr.Direction != storage.Outgoing || tr.State == storage.TransferFailed {
			continue
		}
		tctx, cancel := context.WithCancel(ctx)
		r, _ := s.claimFor(tr.ID, tr.Peer, false, cancel)
		if r == nil {
			cancel()
			continue
		}
		wg.Go(func() {
			defer s.release(tr.ID)
			defer cancel()
			s.runOutgoing(tctx, r, tr, open)
		})
	}
}

type readResult struct {
	fr  protocol.Frame
	err error
}

// runOutgoing performs one attempt at tr. Interruptions leave tr stored for
// the next attempt; definitive outcomes are recorded via finishOutgoing.
func (s *Service) runOutgoing(ctx context.Context, r *running, tr storage.Transfer, open Opener) {
	defer s.honourUserCancel(r, tr.ID)
	conn, err := open(ctx)
	if err != nil {
		s.log.Debug("open file stream", "err", err)
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer conn.Close()

	if tr.State == storage.TransferCancelled {
		if decline(conn, tr.ID, "cancelled by the sender") == nil {
			if err := s.cfg.Store.Delete(tr.ID); err != nil {
				s.log.Warn("delete cancelled transfer", "err", err)
			}
		}
		return
	}
	offset, ok := s.offer(conn, tr)
	if !ok {
		return
	}
	tr.Offset = offset
	s.notify(EventStarted, infoOf(tr, StateActive))

	results := make(chan readResult, 1)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer conn.Close() // unblocks the reader before wg.Wait
	wg.Go(func() {
		fr, err := conn.ReadFrame()
		results <- readResult{fr, err}
	})
	s.finishAttempt(ctx, conn, tr, results)
}

// offer sends the offer and waits for the receiver's decision. ok is false
// when the attempt is over (interrupted, or declined and recorded).
func (s *Service) offer(conn Conn, tr storage.Transfer) (offset uint64, ok bool) {
	err := send(conn, protocol.MsgFileOffer, &protocol.FileOffer{
		TransferID: tr.ID, Name: tr.Name, Size: tr.Size, IsDir: tr.IsDir, Hash: tr.Hash,
	})
	if err != nil {
		return 0, false
	}
	fr, err := conn.ReadFrame() // the receiver may be waiting for its user
	if err != nil {
		return 0, false
	}
	switch fr.Type {
	case protocol.MsgFileCancel:
		var m protocol.FileCancel
		if decode(fr, protocol.MsgFileCancel, &m) == nil {
			s.finishOutgoing(tr, EventCancelled, "declined by the receiver: "+printableReason(m.Reason))
		}
		return 0, false
	case protocol.MsgFileComplete: // received earlier; only the reply was lost
		var m protocol.FileComplete
		if decode(fr, protocol.MsgFileComplete, &m) == nil && m.TransferID == tr.ID && m.Hash == tr.Hash {
			s.finishOutgoing(tr, EventCompleted, "")
		}
		return 0, false
	}
	var acc protocol.FileAccept
	if err := decode(fr, protocol.MsgFileAccept, &acc); err != nil || acc.TransferID != tr.ID || acc.Offset > tr.Size {
		s.log.Warn("bad answer to file offer", "peer", tr.Peer.String(), "err", err)
		return 0, false
	}
	return acc.Offset, true
}

func (s *Service) finishAttempt(ctx context.Context, conn Conn, tr storage.Transfer, results chan readResult) {
	err := s.stream(ctx, conn, tr, results)
	var cancelled *remoteCancel
	switch {
	case errors.As(err, &cancelled):
		s.finishOutgoing(tr, EventCancelled, "cancelled by the receiver: "+cancelled.reason)
		return
	case errors.Is(err, errSourceChanged):
		_ = decline(conn, tr.ID, "the source changed while sending")
		s.finishOutgoing(tr, EventFailed, err.Error())
		return
	case err != nil:
		return // interrupted; retried later
	}
	// All data sent; wait for the receiver's verdict.
	select {
	case res := <-results:
		s.verdict(tr, res)
	case <-ctx.Done():
	}
}

func (s *Service) verdict(tr storage.Transfer, res readResult) {
	if res.err != nil {
		return // interrupted: the next attempt re-offers and learns the outcome
	}
	switch res.fr.Type {
	case protocol.MsgFileComplete:
		var m protocol.FileComplete
		if decode(res.fr, protocol.MsgFileComplete, &m) == nil && m.TransferID == tr.ID && m.Hash == tr.Hash {
			s.finishOutgoing(tr, EventCompleted, "")
		}
	case protocol.MsgFileCancel:
		var m protocol.FileCancel
		if decode(res.fr, protocol.MsgFileCancel, &m) == nil {
			s.finishOutgoing(tr, EventFailed, "rejected by the receiver: "+printableReason(m.Reason))
		}
	}
}

// honourUserCancel runs when an attempt ends, however it ended: if the user
// cancelled it and it is still queued (not finished meanwhile), it is marked
// cancelled so the receiver is told and it is never offered again.
func (s *Service) honourUserCancel(r *running, id protocol.ID) {
	if !s.userCancelled(r) {
		return
	}
	tr, err := s.cfg.Store.Get(id)
	if err != nil || tr.State != storage.TransferActive {
		return
	}
	if err := s.markOutgoingCancelled(tr); err != nil {
		s.log.Warn("record cancelled transfer", "err", err)
	}
}

type remoteCancel struct{ reason string }

func (e *remoteCancel) Error() string { return "transfer: cancelled by the receiver: " + e.reason }

var errSourceChanged = errors.New("the source file changed size while sending")

// stream sends tr's data from its offset and then FileComplete. It stops
// early if the receiver cancels.
func (s *Service) stream(ctx context.Context, conn Conn, tr storage.Transfer, results chan readResult) error {
	f, err := os.Open(tr.TempPath)
	if err != nil {
		return fmt.Errorf("%w: %w", errSourceChanged, err)
	}
	defer f.Close()
	if _, err := f.Seek(int64(tr.Offset), io.SeekStart); err != nil { // #nosec G115 -- Offset <= Size (checked on FileAccept), Size comes from a local stat
		return fmt.Errorf("%w: %w", errSourceChanged, err)
	}
	buf := make([]byte, s.cfg.ChunkSize)
	off, lastReport := tr.Offset, tr.Offset
	for off < tr.Size {
		select {
		case res := <-results: // the receiver only speaks early to cancel
			return earlyAnswer(res)
		default:
		}
		n, err := io.ReadFull(f, buf[:min(uint64(len(buf)), tr.Size-off)])
		if err != nil {
			return fmt.Errorf("%w: %w", errSourceChanged, err)
		}
		if err := send(conn, protocol.MsgFileChunk, &protocol.FileChunk{TransferID: tr.ID, Offset: off, Data: buf[:n]}); err != nil {
			return err
		}
		off += uint64(n) // #nosec G115 -- Read never returns a negative count
		if off-lastReport >= s.cfg.PersistEvery {
			lastReport = off
			info := infoOf(tr, StateActive)
			info.Offset = off
			s.notify(EventProgress, info)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return send(conn, protocol.MsgFileComplete, &protocol.FileComplete{TransferID: tr.ID, Hash: tr.Hash})
}

func earlyAnswer(res readResult) error {
	if res.err != nil {
		return res.err
	}
	var m protocol.FileCancel
	if err := decode(res.fr, protocol.MsgFileCancel, &m); err != nil {
		return err
	}
	return &remoteCancel{reason: printableReason(m.Reason)}
}

// finishOutgoing records a definitive outcome: success and cancellation
// remove the transfer, failure keeps it (with its reason) until dismissed.
func (s *Service) finishOutgoing(tr storage.Transfer, kind EventKind, reason string) {
	s.removeStaging(tr)
	tr.Reason = reason
	info := infoOf(tr, StateFailed)
	switch kind {
	case EventCompleted:
		info.State, info.Offset = StateActive, tr.Size
		if err := s.cfg.Store.Delete(tr.ID); err != nil {
			s.log.Warn("delete finished transfer", "err", err)
		}
	case EventCancelled:
		info.State = StateCancelled
		if err := s.cfg.Store.Delete(tr.ID); err != nil {
			s.log.Warn("delete declined transfer", "err", err)
		}
	default:
		tr.State, tr.UpdatedAt = storage.TransferFailed, s.cfg.Now()
		if err := s.cfg.Store.Put(tr); err != nil {
			s.log.Warn("record failed transfer", "err", err)
		}
	}
	s.notify(kind, info)
}
