//go:build !js

package websocket

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// The page sends messages one after the other and reports the first wrong answer.
const page = `<!doctype html><script>
const text = i => "message " + i + " " + "You see a mongoose here. ".repeat(i % 50);
const ws = new WebSocket("ws://" + location.host + "/ws");
let i = 0;
const report = result => fetch("/result", {method: "POST", body: result});
ws.onopen = () => ws.send(text(i));
ws.onmessage = event => {
	if (event.data !== text(i)) return report("answer " + i + " is " + event.data);
	if (++i === 300) return report("ok " + ws.extensions);
	setTimeout(() => ws.send(text(i)), 2);
};
ws.onclose = event => report("closed after " + i + " messages: " + event.code);
</script>`

func findBrowser() string {
	for _, name := range []string{
		"google-chrome", "chromium", "chrome", "msedge",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		os.Getenv("ProgramFiles") + `\Google\Chrome\Application\chrome.exe`,
	} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	return ""
}

func TestBrowser(t *testing.T) {
	browser := findBrowser()
	if browser == "" {
		t.Skip("no Chrome here")
	}
	ctx := testContext(t)
	conns := make(chan *Conn, 1)
	result := make(chan string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, page)
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionContextTakeover})
		if err != nil {
			t.Error(err)
			return
		}
		conns <- c
	})
	mux.HandleFunc("/result", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		select {
		case result <- string(b):
		default:
		}
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	s := &http.Server{Handler: mux}
	go s.Serve(listener{l, nil})
	defer s.Close()

	profile, err := os.MkdirTemp("", "turnover-chrome")
	check(t, err)
	browserCtx, stop := context.WithCancel(ctx)
	cmd := exec.CommandContext(browserCtx, browser, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
		"--no-proxy-server", "--user-data-dir="+profile, "--remote-debugging-port=0", "http://"+l.Addr().String()+"/")
	check(t, cmd.Start())
	defer func() {
		stop()
		_ = cmd.Wait()
		for range 50 { // its helper processes take a moment to let go of the files
			if os.RemoveAll(profile) == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()

	var server *Conn
	select {
	case server = <-conns:
	case <-ctx.Done():
		t.Fatal("the browser did not connect")
	}
	sender, receiver := linkPair(t)
	moves := 0
	for {
		stopped := make(chan leftover, 1)
		go func(c *Conn) { stopped <- echo(ctx, c) }(server)
		select {
		case got := <-result:
			if !strings.HasPrefix(got, "ok") {
				t.Fatal(got)
			}
			if len(server.window) != windowSize {
				t.Errorf("window of %d bytes", len(server.window))
			}
			t.Logf("%s, %d moves, %s", browser, moves, got)
			check(t, server.CloseNow())
			return
		case <-ctx.Done():
			t.Fatal("no result from the browser")
		case <-time.After(20 * time.Millisecond):
		}
		server = move(t, sender, receiver, server)
		moves++
		unanswered := <-stopped
		check(t, unanswered.err)
		if unanswered.p != nil {
			check(t, server.Write(ctx, websocket.MessageText, unanswered.p))
		}
	}
}
