//go:build !js

package websocket

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"testing"

	"github.com/coder/websocket"

	"github.com/MongooseMoo/turnover"
)

const roleEnv = "TURNOVER_TEST_ROLE"

// The test binary also runs as the new version of a server.
func TestMain(m *testing.M) {
	if os.Getenv(roleEnv) == "" {
		os.Exit(m.Run())
	}
	if err := newServer(); err != nil {
		fmt.Fprintln(os.Stderr, "new server:", err)
		os.Exit(1)
	}
}

// newServer takes one connection and answers with its process ID until the client leaves.
func newServer() error {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	link, err := turnover.Parent()
	if err != nil {
		return err
	}
	sock, state, err := link.Receive(ctx, Check)
	if err != nil {
		return err
	}
	c, err := Resume(sock, state, nil)
	if err != nil {
		return err
	}
	for {
		kind, p, err := c.Read(ctx)
		if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
			return nil
		}
		if err == nil {
			err = c.Write(ctx, kind, fmt.Appendf(nil, "%d %s", os.Getpid(), p))
		}
		if err != nil {
			return err
		}
	}
}

func TestMoveToAnotherProcess(t *testing.T) {
	ctx := testContext(t)
	server, client := pair(t, true, websocket.CompressionContextTakeover)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), roleEnv+"=new")
	cmd.Stderr = os.Stderr
	link, err := turnover.Start(cmd)
	check(t, err)
	defer link.Close()

	// One message is read here, and one is on its way during the move.
	check(t, client.Write(ctx, websocket.MessageText, text(20)))
	_, _, err = server.Read(ctx)
	check(t, err)
	check(t, client.Write(ctx, websocket.MessageText, text(27)))
	check(t, server.Send(ctx, link, justState))
	for _, i := range []int{27, 34} {
		if i != 27 {
			check(t, client.Write(ctx, websocket.MessageText, text(i)))
		}
		_, p, err := client.Read(ctx)
		check(t, err)
		if want := fmt.Sprintf("%d %s", cmd.Process.Pid, text(i)); string(p) != want {
			t.Fatalf("read %.60q, want %.60q", p, want)
		}
	}
	check(t, client.Close(websocket.StatusNormalClosure, ""))
	check(t, cmd.Wait())
}
