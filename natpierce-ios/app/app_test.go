package app

import (
	"testing"

	"natpierce.local/core/internal/core"
)

func TestComputers(t *testing.T) {
	s := core.State{PCID: "10000001", Session: "123456", Peers: []core.Peer{
		{ID: "10000001"}, {ID: ""}, {ID: "bad-code"},
		{ID: "1234567", Name: "desktop"}, {ID: "1234567", Name: "PC"},
	}}
	if len(computers(s)) != 0 {
		t.Fatal("logged out")
	}
	s.LoggedIn = true
	if got := computers(s); len(got) != 1 || got[0].Name != "PC" {
		t.Fatal(got)
	}
	s.Peers = append(s.Peers, core.Peer{ID: "123456", Name: "laptop"})
	if got := computers(s); len(got) != 2 || got[0].ID != "1234567" || got[1].ID != "123456" || got[1].Name != "laptop" {
		t.Fatal("expected server order, not sorted IDs")
	}
}
