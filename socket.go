//go:build unix || windows

package turnover

import (
	"errors"
	"net"
	"os"
)

func (s *socket) open() (conn net.Conn, err error) {
	err = s.use(func(f *os.File) (err error) {
		conn, err = net.FileConn(f)
		return err
	})
	return conn, err
}

func (s *socket) openListener() (*net.TCPListener, error) {
	var ln net.Listener
	err := s.use(func(f *os.File) (err error) {
		ln, err = net.FileListener(f)
		return err
	})
	if err != nil {
		return nil, err
	}
	tcp, ok := ln.(*net.TCPListener)
	if !ok {
		_ = ln.Close()
		return nil, errors.New("not a TCP listener")
	}
	return tcp, nil
}
