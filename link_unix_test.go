//go:build unix

package turnover

import (
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// startedPair returns both ends of a link like the one that Start makes.
func startedPair(t *testing.T) (sender, receiver *Link) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	check(t, err)
	sender, err = linkFromFD(fds[0])
	check(t, err)
	receiver, err = linkFromFD(fds[1])
	check(t, err)
	return sender, receiver
}

// staleError is a socket whose writes succeed and report an error all the same.
type staleError struct{ net.Conn }

func (staleError) Write(b []byte) (int, error) { return len(b), unix.EAGAIN }

func TestErrorFromCompleteWrite(t *testing.T) {
	s, _ := tcpPair(t)
	c, err := Wrap(s)
	check(t, err)
	c.sock = staleError{s}
	if n, err := c.Write([]byte("hello")); n != 5 || err != nil {
		t.Fatalf("Write: %d, %v", n, err)
	}
}
