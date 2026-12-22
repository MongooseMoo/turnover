//go:build !unix && !windows

package turnover

import (
	"errors"
	"net"
	"os/exec"
	"syscall"
)

func prepareSocket(syscall.RawConn) error { return nil }

func (c *Conn) send(b []byte) (int, error) { return c.sock.Write(b) }

type socket struct{}

func (s *socket) discard() {}

func (s *socket) open() (net.Conn, error) { return nil, errors.ErrUnsupported }

func (s *socket) openListener() (*net.TCPListener, error) { return nil, errors.ErrUnsupported }

func (l *Link) writeOffer(byte, syscall.RawConn, []byte) error { return errors.ErrUnsupported }

func (l *Link) readHeader() ([]byte, *socket, error) { return nil, nil, errors.ErrUnsupported }

func isDisconnect(error) bool { return false }

// Start returns [errors.ErrUnsupported]: this system cannot move sockets.
func Start(*exec.Cmd) (*Link, error) { return nil, errors.ErrUnsupported }

// Parent returns [ErrNoLink]: this system cannot move sockets.
func Parent() (*Link, error) { return nil, ErrNoLink }
