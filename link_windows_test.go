package turnover

import (
	"net"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// startedPair returns both ends of a link like the one that Start makes.
func startedPair(t *testing.T) (sender, receiver *Link) {
	ours, theirs, err := pipePair()
	check(t, err)
	return newLink(ours), newLink(os.NewFile(uintptr(theirs), "turnover link"))
}

// A socket closed with CloseHandle spoils the next duplicate with its number.
func TestMoveWithStaleHandles(t *testing.T) {
	ctx := testContext(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	defer l.Close()
	client, err := net.Dial("tcp", l.Addr().String())
	check(t, err)
	defer client.Close()
	sock, err := l.Accept()
	check(t, err)
	c, err := Wrap(sock)
	check(t, err)
	sender, receiver := linkPair(t)
	for range 300 {
		for range 4 {
			s, err := windows.Socket(windows.AF_INET, windows.SOCK_STREAM, windows.IPPROTO_TCP)
			check(t, err)
			check(t, windows.CloseHandle(s))
		}
		got := receive(t, receiver, nil)
		check(t, sender.Send(ctx, c, nil))
		r := <-got
		check(t, r.err)
		c = r.conn
	}
	defer c.Close()
	_, err = client.Write([]byte("x"))
	check(t, err)
	b := make([]byte, 1)
	_, err = c.Read(b)
	check(t, err)
}
