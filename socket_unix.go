//go:build unix

package turnover

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func prepareSocket(syscall.RawConn) error { return nil }

// send writes b to the socket and reports exactly how much the kernel took.
func (c *Conn) send(b []byte) (int, error) { return writeAll(c.sock, b) }

// A socket is a received descriptor that is not in use yet.
type socket struct{ fd int }

func (s *socket) discard() {
	if s != nil && s.fd >= 0 {
		_ = unix.Close(s.fd)
		s.fd = -1
	}
}

// use calls open with the socket as an os.File, from which package net makes its
// own duplicate, and then closes the socket.
func (s *socket) use(open func(*os.File) error) error {
	if s == nil || s.fd < 0 {
		return errors.New("no socket was sent")
	}
	f := os.NewFile(uintptr(s.fd), "turnover")
	s.fd = -1
	defer f.Close()
	return open(f)
}

// writeOffer sends an offer with the socket attached to its first byte.
func (l *Link) writeOffer(kind byte, rc syscall.RawConn, body []byte) error {
	conn, ok := l.s.(*net.UnixConn)
	if !ok {
		return errors.New("turnover: the link cannot carry sockets")
	}
	m := message(kind, body)
	defer clear(m)
	var n int
	var sendErr error
	// The descriptor is sent directly: os.File.Fd would make the socket
	// blocking for this process too, which has to keep using it if the move fails.
	err := rc.Control(func(fd uintptr) {
		n, _, sendErr = conn.WriteMsgUnix(m[:messageHeaderLen], unix.UnixRights(int(fd)), nil)
	})
	if err = errors.Join(err, sendErr); err != nil {
		return err
	}
	_, err = writeAll(conn, m[n:])
	return err
}

func (l *Link) readHeader() ([]byte, *socket, error) {
	conn, ok := l.s.(*net.UnixConn)
	if !ok {
		return nil, nil, errors.New("turnover: the link cannot carry sockets")
	}
	header := make([]byte, messageHeaderLen)
	control := make([]byte, unix.CmsgSpace(4))
	n, controlLen, _, _, err := conn.ReadMsgUnix(header, control)
	if err == nil && n == 0 {
		err = io.EOF
	}
	if err != nil {
		return nil, nil, err
	}
	sock, err := parseRights(control[:controlLen])
	if err != nil {
		return header[:n], nil, err
	}
	m, err := io.ReadFull(conn, header[n:])
	return header[:n+m], sock, noEOF(err)
}

func parseRights(control []byte) (*socket, error) {
	if len(control) == 0 {
		return nil, nil
	}
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return nil, err
	}
	var sock *socket
	for i := range messages {
		fds, err := unix.ParseUnixRights(&messages[i])
		if err != nil {
			continue // not descriptors
		}
		for _, fd := range fds {
			sock.discard() // an offer carries one
			sock = &socket{fd}
		}
	}
	return sock, nil
}

func isDisconnect(err error) bool {
	return errors.Is(err, unix.EPIPE) || errors.Is(err, unix.ECONNRESET) || errors.Is(err, unix.ENOTCONN)
}

// Start starts cmd as the process that takes over, with a link to it that no
// other process can reach. The new process gets its end from [Parent].
//
// Do not call cmd.Start as well. The caller still has to call cmd.Wait, unless
// it exits first; the new process then keeps running.
func Start(cmd *exec.Cmd) (*Link, error) {
	syscall.ForkLock.RLock()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, os.NewSyscallError("socketpair", err)
	}
	theirs := os.NewFile(uintptr(fds[1]), "turnover link")
	defer theirs.Close()
	ours, err := linkFromFD(fds[0])
	if err != nil {
		return nil, err
	}
	const firstExtraFile = 3
	number := firstExtraFile + len(cmd.ExtraFiles)
	cmd.ExtraFiles = append(cmd.ExtraFiles, theirs)
	cmd.Env = append(cmd.Environ(), linkEnv+"="+strconv.Itoa(number))
	if err := cmd.Start(); err != nil {
		_ = ours.Close()
		return nil, err
	}
	return ours, nil
}

// Parent returns the link to the process that started this one with [Start], or
// [ErrNoLink]. It works once.
func Parent() (*Link, error) {
	value, ok := os.LookupEnv(linkEnv)
	if !ok {
		return nil, ErrNoLink
	}
	if err := os.Unsetenv(linkEnv); err != nil {
		return nil, err
	}
	fd, err := strconv.Atoi(value)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	return linkFromFD(fd)
}

// linkFromFD takes ownership of fd.
func linkFromFD(fd int) (*Link, error) {
	f := os.NewFile(uintptr(fd), "turnover link")
	if f == nil {
		return nil, unix.EBADF
	}
	defer f.Close()
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	u, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("turnover: inherited link is not a Unix socket")
	}
	return newLink(u), nil
}
