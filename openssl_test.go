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

// This checks key updates against implementations that are not ours, which the
// crypto/tls client cannot do. OpenSSL and LibreSSL both answer when we ask for
// new keys. Only OpenSSL's client has commands that start a change itself.
func TestOpenSSLClient(t *testing.T) {
	t.Parallel()
	path, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("no openssl command")
	}
	version, err := exec.Command(path, "version").Output()
	check(t, err)
	t.Logf("%s", version)
	const weAsk = "we ask"
	steps := []string{"", weAsk, weAsk}
	if strings.HasPrefix(string(version), "OpenSSL ") {
		steps = append(steps, "k", "K", weAsk, "K", "k") // K also asks us to change ours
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
	for _, command := range steps {
		before := string(conn.tls.Read.Secret)
		switch command {
		case "":
		case weAsk:
			// The client need not answer until it sends data. LibreSSL answers
			// at once and OpenSSL waits, so the answer is checked below.
			conn.updateKeys(t, 1)
		default:
			_, err := io.WriteString(stdin, command+"\n")
			check(t, err)
			// The change brings no data, so a Read only times out after handling it.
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
		if changed := string(conn.tls.Read.Secret) != before; changed != (command != "") {
			t.Fatalf("%q: client changed its keys: %v", command, changed)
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
