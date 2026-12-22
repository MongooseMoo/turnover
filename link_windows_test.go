package turnover

import (
	"os"
	"testing"
)

// startedPair returns both ends of a link like the one that Start makes.
func startedPair(t *testing.T) (sender, receiver *Link) {
	ours, theirs, err := pipePair()
	check(t, err)
	return newLink(ours), newLink(os.NewFile(uintptr(theirs), "turnover link"))
}
