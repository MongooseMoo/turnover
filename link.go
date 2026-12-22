package turnover

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// linkEnv tells a process started by Start which inherited handle is its link.
const linkEnv = "TURNOVER_LINK"

// ErrNoLink is returned by [Parent] in a process that Start did not start.
var ErrNoLink = errors.New("turnover: not started by turnover.Start")

// A RefusedError says why the receiving process did not take a connection. The
// sending process still owns it, and the link still works.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "turnover: connection refused: " + e.Reason }

// A move goes through these messages, each one byte of kind, a four-byte length
// and a body:
//
//	receiver  ask     its process ID; it is ready for a connection
//	sender    offer   the socket and its state; the sender has stopped using both
//	receiver  accept  it can take the connection, or refuse and the reason
//	sender    commit  the receiver owns the connection from here
//
// The sender gives the connection up only by sending commit, and the receiver
// touches it only after receiving commit. If the link breaks in between, the
// sender carries on and the receiver drops its copy, so two processes never
// use one connection.
const (
	msgAsk    = 'a'
	msgOffer  = 'o'
	msgAccept = 'y'
	msgRefuse = 'n'
	msgCommit = 'c'

	messageHeaderLen = 5
	maxMessage       = 64 << 20
)

type stream interface {
	io.ReadWriteCloser
	SetDeadline(t time.Time) error
}

// A Link carries connections from one process to another on the same machine.
//
// Everything on a link is trusted: it carries live TLS keys. [Start] makes a
// link that no other process can reach.
type Link struct {
	mu      sync.Mutex
	s       stream
	timeout time.Duration // how long a connection may stay paused
	peer    uint32        // process ID of the receiver, once it has asked
	asked   bool          // the receiver is waiting for an offer
	err     error         // set once the link is unusable
}

func newLink(s stream) *Link { return &Link{s: s, timeout: 10 * time.Second} }

// NewLink returns a link over a Unix domain socket, for processes that did not
// start each other. It works on Windows too. Only the two processes may be able
// to reach the socket, so keep it in a directory private to their user.
func NewLink(conn *net.UnixConn) *Link { return newLink(conn) }

// Close closes the link. Connections that have not moved are not affected.
func (l *Link) Close() error { return l.s.Close() }

// fail makes the link unusable, so that the other process cannot be left
// waiting for the rest of a move.
func (l *Link) fail(err error) error {
	if l.err == nil {
		l.err = err
		_ = l.s.Close()
	}
	return err
}

// Send moves c, with data that the other process needs to carry on serving it,
// to the process that calls [Link.Receive].
//
// It first waits for that process to be ready, for as long as ctx allows and
// without disturbing c. Then it pauses c and moves it, which ctx does not
// interrupt. If Send returns an error, c has not moved and works as before.
func (l *Link) Send(ctx context.Context, c *Conn, data []byte) error {
	return l.SendFunc(ctx, c, func() ([]byte, error) { return data, nil })
}

// SendFunc is like [Link.Send], but gets the data by calling a function once the
// other process is ready. The function can bring its own use of c to a stop, so
// that the data is exact. The other process waits meanwhile. If the function
// returns an error, c does not move and SendFunc returns that error.
func (l *Link) SendFunc(ctx context.Context, c *Conn, data func() ([]byte, error)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	if !l.asked {
		kind, body, _, err := l.next(ctx)
		if err != nil {
			return err
		}
		if kind != msgAsk || len(body) != 4 {
			return l.fail(errors.New("turnover: unexpected message on the link"))
		}
		l.peer, l.asked = binary.BigEndian.Uint32(body), true
	}
	extra, err := data()
	if err != nil {
		return err
	}

	c.mv.Lock()
	defer c.mv.Unlock()
	if c.moved.Load() {
		return ErrMoved
	}
	c.pause()
	c.rmu.Lock()
	defer c.rmu.Unlock()
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := l.offer(c, extra); err != nil {
		c.resume()
		c.sendPending()
		return err
	}
	c.moved.Store(true)
	if c.tls != nil {
		c.tls.Read.wipe()
		c.tls.Write.wipe()
	}
	_ = c.sock.Close() // the receiver's socket keeps the connection open
	return nil
}

// offer runs the sender's side of a move. After an error c has not moved.
func (l *Link) offer(c *Conn, data []byte) error {
	st, err := c.snapshot(data)
	if err != nil {
		return err
	}
	body, err := json.Marshal(st)
	if err != nil {
		return err
	}
	defer clear(body)
	if len(body) > maxMessage {
		return errors.New("turnover: connection state is too large")
	}
	if err := l.s.SetDeadline(time.Now().Add(l.timeout)); err != nil {
		return l.fail(err)
	}
	l.asked = false
	if err := l.writeOffer(c.rc, body); err != nil {
		return l.fail(err)
	}
	kind, reason, _, err := l.read()
	if err != nil {
		return l.fail(noEOF(err))
	}
	switch kind {
	case msgAccept:
	case msgRefuse:
		return &RefusedError{string(reason)}
	default:
		return l.fail(errors.New("turnover: unexpected message on the link"))
	}
	if err := l.write(msgCommit, nil); err != nil {
		return l.fail(err)
	}
	return nil
}

// Receive waits for the next connection and returns it with the data that was
// sent along. It returns [io.EOF] once the other process has closed the link.
//
// If check is not nil, Receive calls it with that data before taking the
// connection. An error from check leaves the connection with the sender, as does
// a state this version of the package cannot read; Receive then returns a
// [RefusedError] and may be called again. The peer is kept waiting while check
// runs.
func (l *Link) Receive(ctx context.Context, check func(data []byte) error) (*Conn, []byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return nil, nil, l.err
	}
	if !l.asked {
		if err := l.s.SetDeadline(time.Now().Add(l.timeout)); err != nil {
			return nil, nil, l.fail(err)
		}
		if err := l.write(msgAsk, binary.BigEndian.AppendUint32(nil, uint32(os.Getpid()))); err != nil {
			if isDisconnect(err) {
				err = io.EOF
			}
			return nil, nil, l.fail(err)
		}
		l.asked = true
	}
	kind, body, sock, err := l.next(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer clear(body)
	defer sock.discard()
	l.asked = false
	if kind != msgOffer {
		return nil, nil, l.fail(errors.New("turnover: unexpected message on the link"))
	}
	st, err := parseState(body)
	if err == nil && check != nil {
		err = check(st.Data)
	}
	if err := l.s.SetDeadline(time.Now().Add(l.timeout)); err != nil {
		return nil, nil, l.fail(err)
	}
	if err != nil {
		reason := err.Error()
		if err := l.write(msgRefuse, []byte(reason[:min(len(reason), 1024)])); err != nil {
			return nil, nil, l.fail(err)
		}
		return nil, nil, &RefusedError{reason}
	}
	if err := l.write(msgAccept, nil); err != nil {
		return nil, nil, l.fail(err)
	}
	// The sender commits or breaks the link. Giving up first could lose a
	// connection that is already committed, so there is no deadline.
	if err := l.s.SetDeadline(time.Time{}); err != nil {
		return nil, nil, l.fail(err)
	}
	kind, _, extra, err := l.read()
	extra.discard()
	if err != nil {
		return nil, nil, l.fail(noEOF(err))
	}
	if kind != msgCommit {
		return nil, nil, l.fail(errors.New("turnover: unexpected message on the link"))
	}
	conn, err := sock.open()
	if err != nil {
		return nil, nil, fmt.Errorf("turnover: open received socket: %w", err)
	}
	c, err := st.conn(conn)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return c, st.Data, nil
}

func parseState(body []byte) (*state, error) {
	var version struct{ Version int }
	if err := json.Unmarshal(body, &version); err != nil {
		return nil, err
	}
	if version.Version != stateVersion {
		return nil, fmt.Errorf("state version %d is not supported", version.Version)
	}
	st := new(state)
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(st); err != nil {
		return nil, err
	}
	if st.TLS != nil {
		if err := st.TLS.init(); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// next waits for the start of a message for as long as ctx allows. Giving up
// while waiting leaves the link usable.
func (l *Link) next(ctx context.Context) (kind byte, body []byte, sock *socket, err error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, nil, err
	}
	if err := l.s.SetDeadline(time.Time{}); err != nil {
		return 0, nil, nil, l.fail(err)
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = l.s.SetDeadline(time.Unix(1, 0))
		close(stopped)
	})
	header, sock, err := l.readHeader()
	if !stop() {
		<-stopped // so that it cannot undo the deadline set below
	}
	if err != nil {
		if len(header) == 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			return 0, nil, nil, context.Cause(ctx)
		}
		if len(header) == 0 && isDisconnect(err) {
			err = io.EOF
		}
		sock.discard()
		return 0, nil, nil, l.fail(err)
	}
	if err := l.s.SetDeadline(time.Now().Add(l.timeout)); err != nil {
		sock.discard()
		return 0, nil, nil, l.fail(err)
	}
	kind, body, err = l.readBody(header)
	if err != nil {
		sock.discard()
		return 0, nil, nil, l.fail(err)
	}
	return kind, body, sock, nil
}

func (l *Link) read() (kind byte, body []byte, sock *socket, err error) {
	header, sock, err := l.readHeader()
	if err == nil {
		kind, body, err = l.readBody(header)
	}
	return kind, body, sock, err
}

func (l *Link) readBody(header []byte) (byte, []byte, error) {
	length := binary.BigEndian.Uint32(header[1:])
	if length > maxMessage {
		return 0, nil, errors.New("turnover: message on the link is too large")
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(l.s, body); err != nil {
		return 0, nil, noEOF(err)
	}
	return header[0], body, nil
}

func message(kind byte, body []byte) []byte {
	m := append(make([]byte, 0, messageHeaderLen+len(body)), kind)
	m = binary.BigEndian.AppendUint32(m, uint32(len(body)))
	return append(m, body...)
}

func (l *Link) write(kind byte, body []byte) error {
	_, err := l.s.Write(message(kind, body))
	return err
}

func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
