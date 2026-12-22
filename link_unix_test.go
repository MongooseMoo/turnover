//go:build unix

package turnover

import (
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
