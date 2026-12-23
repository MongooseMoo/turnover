//go:build !js

package websocket

import (
	"bufio"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"os"
	"sync"
	"time"

	"github.com/MongooseMoo/turnover"
)

// frames is the connection that the WebSocket package reads and writes.
//
// Its Read never goes past the end of a frame. So when the package reads on, it
// has dealt with every frame it got, and frames knows which bytes belong to
// messages nobody has read yet. Its output is a queue: a message is in the queue
// as a whole before anything waits for the client. Whoever waits for output to
// be sent sends the queue.
type frames struct {
	sock *turnover.Conn

	mu      sync.Mutex
	changed *sync.Cond // any field below, for those who wait
	moving  bool
	moved   bool
	closed  bool

	reading    bool   // sock.Read is running
	store      []byte // backing store of in
	in         []byte // received and not yet passed on
	left       uint64 // what remains of the current frame
	message    []byte // passed on, from the start of the message being read
	control    int    // where in message a control frame starts, or -1
	compressed bool   // the message being read

	encoding bool   // a message is being put in the queue
	writing  bool   // write is running
	out      []byte // the queue
	sent     uint64 // bytes sent in all
	werr     error
}

func newFrames(sock *turnover.Conn, in []byte) *frames {
	f := &frames{sock: sock, in: in, control: -1, store: make([]byte, 4096)}
	f.changed = sync.NewCond(&f.mu)
	return f
}

// hijacked returns what an http.Hijacker returns.
func (f *frames) hijacked() (net.Conn, *bufio.ReadWriter, error) {
	return f, bufio.NewReadWriter(bufio.NewReader(f), bufio.NewWriter(f)), nil
}

// err says why the connection cannot be used. The caller holds mu.
func (f *frames) err() error {
	switch {
	case f.moved:
		return turnover.ErrMoved
	case f.closed:
		return net.ErrClosed
	}
	return f.werr
}

func (f *frames) hasMoved() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.moved
}

// waitMove waits for the end of a move and reports whether the connection has
// moved. The caller holds mu.
func (f *frames) waitMove() bool {
	for f.moving {
		f.changed.Wait()
	}
	return f.moved
}

func (f *frames) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.left == 0 {
		if f.control >= 0 {
			f.message = f.message[:f.control] // it has been dealt with
			f.control = -1
		}
		for {
			size, ok := frameSize(f.in)
			if ok {
				f.left = size
				break
			}
			if err := f.receive(); err != nil {
				return 0, err
			}
		}
		const compressed, control = 0x40, 0x08
		if first := f.in[0]; first&control != 0 {
			f.control = len(f.message)
		} else if first&0x0f != 0 { // not a continuation
			f.compressed = first&compressed != 0
		}
	}
	for len(f.in) == 0 {
		if err := f.receive(); err != nil {
			return 0, err
		}
	}
	n := copy(p, f.in[:min(uint64(len(f.in)), f.left)])
	f.message = append(f.message, f.in[:n]...)
	f.in = f.in[n:]
	f.left -= uint64(n)
	return n, nil
}

// frameSize returns the length of the frame that b starts with, and false if b
// is too short to tell.
func frameSize(b []byte) (uint64, bool) {
	if len(b) < 2 {
		return 0, false
	}
	size := uint64(2)
	if b[1]&0x80 != 0 {
		size += 4 // mask
	}
	switch n := b[1] & 0x7f; n {
	case 126:
		if len(b) < 4 {
			return 0, false
		}
		size += 2 + uint64(binary.BigEndian.Uint16(b[2:]))
	case 127:
		if len(b) < 10 {
			return 0, false
		}
		// The WebSocket package refuses lengths over 63 bits.
		size += 8 + min(binary.BigEndian.Uint64(b[2:]), math.MaxInt64)
	default:
		size += uint64(n)
	}
	return size, true
}

// receive adds to f.in, which is empty or holds part of a frame's header.
func (f *frames) receive() error {
	for {
		f.waitMove()
		if f.moved || f.closed {
			return f.err()
		}
		have := copy(f.store, f.in)
		f.in = f.store[:have]
		f.reading = true
		f.mu.Unlock()
		n, err := f.sock.Read(f.store[have:])
		f.mu.Lock()
		f.reading = false
		f.changed.Broadcast()
		f.in = f.store[:have+n]
		if n > 0 {
			return nil
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) { // only pause sets a deadline
			return err
		}
	}
}

// endMessage records that the message passed on last has been read, and reports
// whether it was compressed. The caller holds mu.
func (f *frames) endMessage() bool {
	if f.message = f.message[:0]; cap(f.message) > 64<<10 {
		f.message = nil
	}
	return f.compressed
}

// Write queues b. For a control frame it also waits until b is sent.
func (f *frames) Write(b []byte) (int, error) {
	f.queue(b)
	f.mu.Lock()
	end, encoding := f.sent+uint64(len(f.out)), f.encoding
	f.mu.Unlock()
	if !encoding {
		if err := f.wait(end, true); err != nil {
			return 0, err
		}
	}
	return len(b), nil
}

func (f *frames) queue(b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.out = append(f.out, b...)
}

// setEncoding returns the position in the output where the queue ends.
func (f *frames) setEncoding(on bool) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.encoding = on
	return f.sent + uint64(len(f.out))
}

// waitSent waits until the output has been sent up to end, or has moved.
func (f *frames) waitSent(end uint64) error { return f.wait(end, false) }

func (f *frames) wait(end uint64, giveWay bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for f.sent < end && !f.moved {
		if giveWay && f.moving {
			return nil // it stays in the queue
		}
		if err := f.err(); err != nil {
			return err
		}
		if f.writing || f.moving {
			f.changed.Wait()
			continue
		}
		f.writing = true
		f.write(end)
	}
	// Others may still wait for what is left, or have given way.
	f.startWriting()
	return nil
}

func (f *frames) sendQueue() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startWriting()
}

// startWriting sees to it that the queue is sent. The caller holds mu.
func (f *frames) startWriting() {
	if !f.writing && !f.moving && len(f.out) > 0 && f.err() == nil {
		f.writing = true
		go f.writeAll()
	}
}

func (f *frames) writeAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.write(math.MaxUint64)
}

// write sends the queue, at least up to end. It writes even if the queue is
// empty, because sock may hold encrypted bytes that pause kept from being sent.
// The caller holds mu, which write releases while it sends, and has set writing.
func (f *frames) write(end uint64) {
	for first := true; (first || len(f.out) > 0 && f.sent < end) && !f.moving && f.err() == nil; first = false {
		b := f.out
		f.mu.Unlock()
		n, err := f.sock.Write(b)
		f.mu.Lock()
		f.sent += uint64(n)
		if f.out = f.out[n:]; len(f.out) == 0 {
			f.out = nil
		}
		if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
			f.werr = err
		}
		f.changed.Broadcast()
	}
	f.writing = false
	f.changed.Broadcast()
}

// pause stops all use of the socket. What was under way waits for resume.
func (f *frames) pause() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.moving = true
	_ = f.sock.SetDeadline(time.Unix(1, 0)) // fails only on a closed socket
	f.changed.Broadcast()
	for f.reading || f.writing {
		f.changed.Wait()
	}
}

func (f *frames) resume(moved bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !moved {
		_ = f.sock.SetDeadline(time.Time{})
	}
	f.moving, f.moved = false, moved
	if f.err() == nil {
		f.writing = true
		go f.writeAll()
	}
	f.changed.Broadcast()
}

// Close closes the socket, unless the connection has moved.
func (f *frames) Close() error {
	f.mu.Lock()
	f.closed = true
	f.changed.Broadcast()
	f.mu.Unlock()
	return f.sock.Close()
}

// The WebSocket package does not use these.

func (f *frames) LocalAddr() net.Addr              { return f.sock.LocalAddr() }
func (f *frames) RemoteAddr() net.Addr             { return f.sock.RemoteAddr() }
func (f *frames) SetDeadline(time.Time) error      { return errors.ErrUnsupported }
func (f *frames) SetReadDeadline(time.Time) error  { return errors.ErrUnsupported }
func (f *frames) SetWriteDeadline(time.Time) error { return errors.ErrUnsupported }
