package turnover

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

const roleEnv = "TURNOVER_TEST_ROLE"

// The test binary also runs as the old and the new version of a small server.
func TestMain(m *testing.M) {
	var err error
	switch os.Getenv(roleEnv) {
	case "":
		os.Exit(m.Run())
	case "old":
		err = oldServer()
	case "new":
		err = newServer()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, os.Getenv(roleEnv), "server:", err)
		os.Exit(1)
	}
}

// oldServer prints its address, serves three clients and, when its standard
// input closes, moves them to a new process and exits.
func oldServer() error {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	cert, _, err := newCertificate()
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	fmt.Println(l.Addr())
	type session struct {
		conn  *Conn
		lines chan int // how many lines it served
	}
	var sessions []session
	for i := range 3 { // plain, TLS 1.2, TLS 1.3
		sock, err := l.Accept()
		if err != nil {
			return err
		}
		var c *Conn
		if i == 0 {
			c, err = Wrap(sock)
		} else {
			c, err = Server(ctx, sock, &tls.Config{Certificates: []tls.Certificate{cert}})
		}
		if err != nil {
			return err
		}
		s := session{c, make(chan int, 1)}
		sessions = append(sessions, s)
		go func() { s.lines <- serveLines(c, 0) }()
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		return err
	}

	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), roleEnv+"=new")
	cmd.Stderr = os.Stderr
	link, err := Start(cmd)
	if err != nil {
		return err
	}
	defer link.Close()
	if err := link.SendListener(ctx, l.(*net.TCPListener), nil); err != nil {
		return err
	}
	for _, s := range sessions {
		// The clients are quiet and each has had one line answered.
		if err := link.Send(ctx, s.conn, []byte("1")); err != nil {
			return err
		}
		if n := <-s.lines; n != 1 {
			return fmt.Errorf("served %d lines before the move", n)
		}
	}
	return nil // and exit, leaving the new process behind
}

func newServer() error {
	link, err := Parent()
	if err != nil {
		return err
	}
	if _, err := Parent(); !errors.Is(err, ErrNoLink) {
		return fmt.Errorf("second Parent: %v", err)
	}
	l, _, err := link.ReceiveListener(context.Background())
	if err != nil {
		return err
	}
	go func() { // until the moved clients have left and the process exits
		for {
			sock, err := l.Accept()
			if err != nil {
				fmt.Fprintln(os.Stderr, "accept:", err)
				return
			}
			c, err := Wrap(sock)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return
			}
			go serveLines(c, 0)
		}
	}()
	done := make(chan int)
	count := 0
	for {
		c, data, err := link.Receive(context.Background(), nil)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		lines, err := strconv.Atoi(string(data))
		if err != nil {
			return err
		}
		count++
		go func() { done <- serveLines(c, lines) }()
	}
	for range count {
		<-done
	}
	return nil
}

// serveLines answers each line with the process ID and the number of the line.
func serveLines(c *Conn, lines int) int {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return lines
		}
		lines++
		fmt.Fprintf(c, "%d %d %s", os.Getpid(), lines, line)
	}
}

func TestUpgradeAcrossProcesses(t *testing.T) {
	old := exec.Command(os.Args[0])
	old.Env = append(os.Environ(), roleEnv+"=old")
	old.Stderr = os.Stderr
	stdin, err := old.StdinPipe()
	check(t, err)
	stdout, err := old.StdoutPipe()
	check(t, err)
	check(t, old.Start())
	address, err := bufio.NewReader(stdout).ReadString('\n')
	check(t, err)

	type client struct {
		net.Conn
		r *bufio.Reader
	}
	var clients []client
	for _, version := range []uint16{0, tls.VersionTLS12, tls.VersionTLS13} {
		c, err := net.Dial("tcp", strings.TrimSpace(address))
		check(t, err)
		if version != 0 {
			secure := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: version, MaxVersion: version})
			check(t, secure.Handshake())
			c = secure
		}
		check(t, c.SetDeadline(time.Now().Add(testTimeout)))
		defer c.Close()
		clients = append(clients, client{c, bufio.NewReader(c)})
	}
	ask := func(c client, text string) (pid, lines int) {
		t.Helper()
		_, err := fmt.Fprintln(c, text)
		check(t, err)
		answer, err := c.r.ReadString('\n')
		check(t, err)
		var echoed string
		_, err = fmt.Sscan(answer, &pid, &lines, &echoed)
		check(t, err)
		if echoed != text {
			t.Fatalf("answer %q to %q", answer, text)
		}
		return pid, lines
	}
	for _, c := range clients {
		if pid, lines := ask(c, "before"); pid != old.Process.Pid || lines != 1 {
			t.Fatalf("answered by process %d as line %d", pid, lines)
		}
	}
	// This client connects before the upgrade, but the old process never accepts it.
	early, err := net.Dial("tcp", strings.TrimSpace(address))
	check(t, err)
	defer early.Close()
	check(t, stdin.Close())
	check(t, old.Wait()) // the old process is gone from here on
	late, err := net.Dial("tcp", strings.TrimSpace(address))
	check(t, err)
	defer late.Close()
	for _, c := range []net.Conn{early, late} {
		check(t, c.SetDeadline(time.Now().Add(testTimeout)))
		if pid, lines := ask(client{c, bufio.NewReader(c)}, "new"); pid == old.Process.Pid || lines != 1 {
			t.Fatalf("a new client was answered by process %d as line %d", pid, lines)
		}
	}
	newPID := 0
	for i, c := range clients {
		for want := 2; want < 5; want++ {
			pid, lines := ask(c, "after")
			if pid == old.Process.Pid || lines != want || newPID != 0 && pid != newPID {
				t.Fatalf("client %d answered by process %d as line %d, want line %d", i, pid, lines, want)
			}
			newPID = pid
		}
	}
	t.Logf("process %d handed its port and 3 connections to process %d and exited", old.Process.Pid, newPID)
}

func TestStateFormat(t *testing.T) {
	// The wire format is a contract between versions. Changing this list means
	// changing stateVersion.
	st := state{Version: stateVersion, Data: []byte{1}, Raw: []byte{1}, Plain: []byte{1}, Pending: []byte{1}, EOF: true,
		TLS: &session{TLSInfo: TLSInfo{ServerName: "s", Protocol: "p", PeerCertificates: [][]byte{{1}}},
			Read: half{Secret: []byte{1}, Key: []byte{1}, IV: []byte{1}}}}
	got, err := json.Marshal(st)
	check(t, err)
	const want = `{"Version":1,"Data":"AQ==","Raw":"AQ==","Plain":"AQ==","Pending":"AQ==","EOF":true,` +
		`"TLS":{"Version":0,"CipherSuite":0,"ServerName":"s","Protocol":"p","PeerCertificates":["AQ=="],` +
		`"Read":{"Secret":"AQ==","Key":"AQ==","IV":"AQ==","Seq":0},"Write":{"Seq":0}}}`
	if string(got) != want {
		t.Errorf("state is written as\n%s\nwant\n%s", got, want)
	}
}
