//go:build unix || windows

package turnover

import (
	"io"
	"testing"
)

// However the end of the link shows, Receive reports it as io.EOF itself.
func TestLinkEnds(t *testing.T) {
	links := map[string]func(t *testing.T) (sender, receiver *Link){"unix": linkPair, "start": startedPair}
	for name, pair := range links {
		for _, when := range []string{"before asking", "while waiting"} {
			t.Run(name+"/"+when, func(t *testing.T) {
				for range 200 {
					sender, receiver := pair(t)
					ctx := testContext(t)
					if when == "while waiting" {
						done := receive(t, receiver, nil)
						check(t, sender.awaitAsk(ctx))
						check(t, sender.Close())
						if r := <-done; r.err != io.EOF {
							t.Fatalf("Receive: %#v", r.err)
						}
					} else {
						check(t, sender.Close())
						if _, _, err := receiver.Receive(ctx, nil); err != io.EOF {
							t.Fatalf("Receive: %#v", err)
						}
					}
					_ = receiver.Close() // closed already, after the error
				}
			})
		}
	}
}
