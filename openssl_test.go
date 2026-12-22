package turnover

import (
	"bufio"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// OpenSSL changes keys on request, which crypto/tls clients cannot do, so this
// checks key updates against an implementation that is not ours.
func TestOpenSSLKeyUpdate(t *testing.T) {
	t.Parallel()
	path, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl command")
	}
	version, err := exec.Command(path, "version").Output()
	check(t, err)
	if !strings.HasPrefix(string(version), "OpenSSL ") {
		t.Skipf("%s has no key update command", strings.TrimSpace(string(version)))
	}
	serverConfig, _ := testConfigs(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	defer l.Close()
	client := exec.Command(path, "s_client", "-connect", l.Addr().String(), "-tls1_3")
	stdin, err := client.StdinPipe()
	check(t, err)
	stdout, err := client.StdoutPipe()
	check(t, err)
	check(t, client.Start())
	defer func() { _ = client.Process.Kill(); _ = client.Wait() }()
	watchdog := time.AfterFunc(testTimeout, func() { _ = client.Process.Kill(); l.Close() })
	defer watchdog.Stop()

	sock, err := l.Accept()
	check(t, err)
	conn, err := Server(testContext(t), sock, serverConfig)
	if err != nil {
		if strings.Contains(err.Error(), "EOF") || strings.Contains(err.Error(), "version") {
			t.Skipf("this openssl cannot connect with TLS 1.3: %v", err)
		}
		t.Fatal(err)
	}
	fromClient := bufio.NewReader(stdout)
	sender, receiver := linkPair(t)
	for _, command := range []string{"", "k", "K", "K", "k"} { // K also asks us to change ours
		if command != "" {
			before := string(conn.tls.Read.Secret)
			_, err := io.WriteString(stdin, command+"\n")
			check(t, err)
			// The command produces no data, so a Read only times out after handling it.
			for deadline := time.Now().Add(testTimeout); string(conn.tls.Read.Secret) == before; {
				if time.Now().After(deadline) {
					t.Fatalf("%s: no key update arrived", command)
				}
				check(t, conn.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
				if n, err := conn.Read(make([]byte, 1)); n != 0 || !isTimeout(err) {
					t.Fatalf("%s: Read: %d, %v", command, n, err)
				}
			}
			check(t, conn.SetReadDeadline(time.Now().Add(testTimeout)))
		}
		conn = move(t, sender, receiver, conn, "")
		_, err := io.WriteString(stdin, "question\n")
		check(t, err)
		got := make([]byte, len("question"))
		_, err = io.ReadFull(conn, got)
		check(t, err)
		if string(got) != "question" {
			t.Fatalf("read %q", got)
		}
		for got[0] != '\n' { // OpenSSL may send CR LF
			_, err = conn.Read(got[:1])
			check(t, err)
		}
		_, err = io.WriteString(conn, "answer\n")
		check(t, err)
		for {
			line, err := fromClient.ReadString('\n')
			check(t, err)
			if strings.HasSuffix(strings.TrimSpace(line), "answer") {
				break
			}
		}
	}
}
