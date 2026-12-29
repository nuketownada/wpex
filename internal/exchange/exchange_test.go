package exchange

import (
	"net"
	"slices"
	"testing"
	"time"
)

func TestExchangeTable_AddPeerAddr(t *testing.T) {
	table := MakeExchangeTable()
	index := uint32(1)
	addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51820")
	now := time.Now()
	if err := table.AddPeerAddr(index, *addr); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	if len(table.peers) != 1 {
		t.Errorf("incorrect number of peers in table, expected 1, got %d", len(table.peers))
	}
	peer := table.peers[index]
	if peer.addr.addr.String() != addr.String() {
		t.Errorf("incorrect address of peer, expected %s, got %s", addr.String(), peer.addr.addr.String())
	}
	if err := table.AddPeerAddr(1, *addr); err == nil {
		t.Errorf("AddPeerAddr didn't return error when adding an existing peer")
	}
	if !peer.expiredAt.After(now) {
		t.Errorf("incorrect ttl of peer")
	}
}

func TestExchangeTable_GetPeerAddr(t *testing.T) {
	table := MakeExchangeTable()
	index := uint32(1)
	addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51820")
	if err := table.AddPeerAddr(index, *addr); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	gotAddr, err := table.GetPeerAddr(index)
	if err != nil {
		t.Errorf("GetPeerAddr failed: %v", err)
	}
	if gotAddr.String() != addr.String() {
		t.Errorf("incorrect address of peer, expected %s, got %s", addr.String(), gotAddr.String())
	}
	_, err = table.GetPeerAddr(0)
	if err == nil {
		t.Errorf("GetPeerAddr didn't return error when accessing an unknown peer")
	}
}

func TestExchangeTable_GetPeerCounterpart(t *testing.T) {
	table := MakeExchangeTable()
	index1 := uint32(1)
	addr1, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51820")
	index2 := uint32(2)
	addr2, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51821")
	index3 := uint32(3)
	addr3, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51822")
	if err := table.AddPeerAddr(index1, *addr1); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	if err := table.AddPeerAddr(index2, *addr2); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	if err := table.AddPeerAddr(index3, *addr3); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	if err := table.AssociatePeers(index1, index2); err != nil {
		t.Errorf("AssociatePeers failed: %v", err)
	}
	c1, err := table.GetPeerCounterpart(index1)
	if err != nil {
		t.Errorf("GetPeerCounterpart failed: %v", err)
	}
	c2, err := table.GetPeerCounterpart(index2)
	if err != nil {
		t.Errorf("GetPeerCounterpart failed: %v", err)
	}
	if c1 != index2 || c2 != index1 {
		t.Errorf("GetPeerCounterpart didn't return correct counterpart")
	}
	if _, err := table.GetPeerCounterpart(index3); err == nil {
		t.Errorf("GetPeerCounterpart didn't return error when retrieve an unknown counterpart")
	}
}

func TestExchangeTable_LinkPeers(t *testing.T) {
	table := MakeExchangeTable()
	index1 := uint32(1)
	addr1, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51820")
	index2 := uint32(2)
	addr2, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51821")
	if err := table.AddPeerAddr(index1, *addr1); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	if err := table.AddPeerAddr(index2, *addr2); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	if err := table.AssociatePeers(index1, index2); err != nil {
		t.Errorf("AssociatePeers failed: %v", err)
	}
	peer1, ok1 := table.peers[index1]
	peer2, ok2 := table.peers[index2]
	if !ok1 || !ok2 {
		t.Errorf("AddPeerAddr failed, peer doesn't exist in the table")
	}
	if peer1.expiredAt != peer2.expiredAt {
		t.Errorf("linked peers don't have same ttl")
	}
	if !peer1.established || !peer2.established {
		t.Errorf("linked peers don't have correct established status")
	}
}

func TestExchangeTable_ListAddrs(t *testing.T) {
	table := MakeExchangeTable()
	addr1, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51820")
	addr2, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51821")

	if err := table.AddPeerAddr(1, *addr1); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	mapAddrs := func(as []net.UDPAddr) []string {
		var strs []string
		for _, a := range as {
			strs = append(strs, a.String())
		}
		slices.Sort(strs)
		return strs
	}
	got := mapAddrs(table.ListAddrs(net.UDPAddr{}))
	expected := []string{"127.0.0.1:51820"}
	if !slices.Equal(got, expected) {
		t.Errorf("ListAddrs returns incorrect values, expected %s, got %s", got, expected)
	}
	got = mapAddrs(table.ListAddrs(*addr1))
	expected = []string{}
	if !slices.Equal(got, expected) {
		t.Errorf("ListAddrs returns incorrect values, expected %s, got %s", got, expected)
	}
	if err := table.AddPeerAddr(2, *addr2); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	got = mapAddrs(table.ListAddrs(*addr1))
	expected = []string{"127.0.0.1:51821"}
	if !slices.Equal(got, expected) {
		t.Errorf("ListAddrs returns incorrect values, expected %s, got %s", got, expected)
	}
	got = mapAddrs(table.ListAddrs(net.UDPAddr{}))
	expected = []string{"127.0.0.1:51820", "127.0.0.1:51821"}
	if !slices.Equal(got, expected) {
		t.Errorf("ListAddrs returns incorrect values, expected %s, got %s", got, expected)
	}
}

func TestExchangeTable_UpdatePeerAddr(t *testing.T) {
	table := MakeExchangeTable()
	index1 := uint32(1)
	addr1, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51820")
	addr12, _ := net.ResolveUDPAddr("udp", "127.0.0.2:51820")
	index2 := uint32(2)
	addr2, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51821")
	if err := table.AddPeerAddr(index1, *addr1); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	if err := table.AddPeerAddr(index2, *addr2); err != nil {
		t.Errorf("AddPeerAddr failed: %v", err)
	}
	if err := table.UpdatePeerAddr(index1, *addr12); err != nil {
		t.Errorf("UpdatePeerAddr failed: %v", err)
	}
	got, err := table.GetPeerAddr(index1)
	if err != nil {
		t.Errorf("GetPeerAddr failed: %v", err)
	}
	if got.String() != addr12.String() {
		t.Errorf("update address failed, expected %s, got %s", addr12.String(), got.String())
	}
}

func TestExchangeTable_DirectInitiation(t *testing.T) {
	table := MakeExchangeTable()
	table.directTimeout = 20 * time.Millisecond
	keyA, keyB := [32]byte{'A'}, [32]byte{'B'}
	addrA, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51820")
	addrB, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51821")
	addrB2, _ := net.ResolveUDPAddr("udp", "127.0.0.1:51822")

	handshake := func(i, r uint32, responder *net.UDPAddr) {
		t.Helper()
		if err := table.AddPeerAddr(r, *responder); err != nil {
			t.Fatal(err)
		}
		if err := table.AssociatePeers(r, i); err != nil {
			t.Fatal(err)
		}
		table.RecordResponse(r, i, keyA, true)
		table.ObserveTransport(r, i, *addrA, false)
	}
	initiate := func(i uint32) (net.UDPAddr, bool) {
		t.Helper()
		if err := table.AddPeerAddr(i, *addrA); err != nil {
			t.Fatal(err)
		}
		return table.DirectInitiation(i, keyB, *addrA)
	}

	if _, ok := initiate(1); ok {
		t.Fatal("directed an initiation to an unknown key")
	}
	handshake(1, 2, addrB)
	if got := table.keys[keyA].addr.String(); got != addrA.String() {
		t.Errorf("key A at %s, expected %s", got, addrA)
	}

	if got, ok := initiate(3); !ok || got.String() != addrB.String() {
		t.Fatalf("initiation for B went to %v (%v), expected %s", got, ok, addrB)
	}
	// Still within directTimeout: another initiation (from someone else,
	// say) is directed too.
	if _, ok := initiate(4); !ok {
		t.Fatal("second initiation within the timeout not directed")
	}
	time.Sleep(30 * time.Millisecond)
	// Unanswered for longer than directTimeout: broadcast.
	if _, ok := initiate(5); ok {
		t.Fatal("initiation directed although the last one went unanswered")
	}
	// B answers the broadcast from its new address.
	handshake(5, 6, addrB2)
	if got, ok := initiate(7); !ok || got.String() != addrB2.String() {
		t.Fatalf("initiation for B went to %v (%v), expected %s", got, ok, addrB2)
	}
}
