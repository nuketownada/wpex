package exchange

import (
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"
)

const (
	endpointTTL  = 1 * time.Minute
	handshakeTTL = 5 * time.Second
	sessionTTL   = 3 * time.Minute
	// How long a directed handshake initiation may go unanswered before
	// initiations for that key are broadcast again. WireGuard retries an
	// initiation every 5s, so its next attempt after a miss is broadcast.
	directTimeout = 3 * time.Second
)

// keyInfo is where a public key's owner was last seen, learned from
// handshakes this relay forwarded (see LearnKeys).
type keyInfo struct {
	addr      net.UDPAddr
	expiredAt time.Time
	// When the oldest directed initiation for this key still waiting for a
	// response was sent; zero if none is waiting.
	unansweredSince time.Time
}

type endpointInfo struct {
	refs      int
	addr      net.UDPAddr
	expiredAt time.Time
}

func (e *endpointInfo) isExpired() bool {
	if e.refs <= 0 && e.expiredAt.Before(time.Now()) {
		return true
	}
	return false
}

type peerInfo struct {
	index       uint32
	addr        *endpointInfo
	established bool
	counterpart uint32
	expiredAt   time.Time
	// For an initiator's index: the public key its initiation was for.
	target    [32]byte
	hasTarget bool
	// The public key behind this index, once a handshake response has
	// told us (see RecordResponse).
	key    [32]byte
	hasKey bool
	// This index sent a handshake response (it is the responder).
	responder bool
	// The initiator's first transport data has been seen: the response
	// was genuine and the keys of both indexes can be trusted.
	confirmed bool
}

func (p *peerInfo) isExpired() bool {
	return p.isExpiredAt(time.Now())
}

func (p *peerInfo) isExpiredAt(t time.Time) bool {
	if p.expiredAt.Before(t) {
		return true
	}
	return false
}

// ExchangeTable is a concurrency-safe table that maintains wireguard peer information.
type ExchangeTable struct {
	mu            sync.RWMutex
	endpoints     map[string]*endpointInfo
	peers         map[uint32]peerInfo
	keys          map[[32]byte]*keyInfo
	directTimeout time.Duration
}

func (t *ExchangeTable) refEndpoint(addr net.UDPAddr) *endpointInfo {
	addrStr := addr.String()
	e, ok := t.endpoints[addrStr]
	if ok {
		e.refs += 1
		return e
	}
	e = &endpointInfo{
		addr: addr,
		refs: 1,
	}
	t.endpoints[addrStr] = e
	return e
}

func (t *ExchangeTable) derefEndpoint(endpoint *endpointInfo) {
	endpoint.refs -= 1
	if endpoint.refs <= 0 {
		endpoint.expiredAt = time.Now().Add(endpointTTL)
	}
}

func (t *ExchangeTable) cleanup() {
	now := time.Now()
	for index, peer := range t.peers {
		if peer.isExpiredAt(now) {
			slog.Debug("remove expired peer information", "index", index)
			t.derefEndpoint(peer.addr)
			delete(t.peers, index)
		}
	}
	for addr, endpoint := range t.endpoints {
		if endpoint.isExpired() {
			slog.Debug("remove expired endpoint information", "addr", addr)
			delete(t.endpoints, addr)
		}
	}
	for key, k := range t.keys {
		if k.expiredAt.Before(now) {
			delete(t.keys, key)
		}
	}
}

// AddPeerAddr adds a new peer's endpoint address to the exchange table.
func (t *ExchangeTable) AddPeerAddr(index uint32, addr net.UDPAddr) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.cleanup()
	if _, ok := t.peers[index]; ok {
		return fmt.Errorf("peer index collision detected on %d", index)
	}
	t.peers[index] = peerInfo{
		index:       index,
		addr:        t.refEndpoint(addr),
		established: false,
		counterpart: 0,
		expiredAt:   time.Now().Add(handshakeTTL),
	}
	return nil
}

// UpdatePeerAddr updates the endpoint address of a peer given its index.
func (t *ExchangeTable) UpdatePeerAddr(index uint32, addr net.UDPAddr) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.cleanup()
	peer, ok := t.peers[index]
	if !ok {
		return fmt.Errorf("failed to update: peer %d not found", index)
	}
	t.derefEndpoint(peer.addr)
	peer.addr = t.refEndpoint(addr)
	t.peers[index] = peer
	return nil
}

// GetPeerAddr retrieves the endpoint address of a peer using its index.
func (t *ExchangeTable) GetPeerAddr(index uint32) (net.UDPAddr, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	peer, ok := t.peers[index]
	if !ok || peer.isExpired() {
		return net.UDPAddr{}, fmt.Errorf("peer %d not found", index)
	}
	return peer.addr.addr, nil
}

// ListAddrs returns all known endpoint addresses from the exchange table.
func (t *ExchangeTable) ListAddrs(exclude net.UDPAddr) []net.UDPAddr {
	t.mu.RLock()
	defer t.mu.RUnlock()

	var addrs []net.UDPAddr
	for _, endpoint := range t.endpoints {
		if !endpoint.isExpired() && endpoint.addr.String() != exclude.String() {
			addrs = append(addrs, endpoint.addr)
		}
	}
	return addrs
}

// AssociatePeers associates two peers in the same wireguard session.
// After linking, the counterpart peer can be retrieved using GetPeerCounterpart.
func (t *ExchangeTable) AssociatePeers(sender, receiver uint32) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.cleanup()
	s, ok := t.peers[sender]
	if !ok {
		return fmt.Errorf("failed to associate peers: sender %d not found", sender)
	}

	r, ok := t.peers[receiver]
	if !ok {
		return fmt.Errorf("failed to associate peers: receiver %d not found", receiver)
	}

	if s.established && r.established && s.counterpart == receiver && r.counterpart == sender {
		return nil
	}

	if s.established || r.established {
		return fmt.Errorf("sender or receiver has already been assoicated with another peer")
	}

	expiredAt := time.Now().Add(sessionTTL)
	s.established = true
	s.counterpart = receiver
	s.expiredAt = expiredAt
	t.peers[sender] = s

	r.established = true
	r.counterpart = sender
	r.expiredAt = expiredAt
	t.peers[receiver] = r

	return nil
}

// GetPeerCounterpart retrieves the counterpart of a given peer from the same session.
func (t *ExchangeTable) GetPeerCounterpart(index uint32) (uint32, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	peer, ok := t.peers[index]
	if !ok || !peer.established || peer.isExpired() {
		return 0, fmt.Errorf("peer %d doesn't exist or has no counterpart", index)
	}

	return peer.counterpart, nil
}

// Contains checks if an address exists in the exchange table.
func (t *ExchangeTable) Contains(addr net.UDPAddr) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()

	endpoint, ok := t.endpoints[addr.String()]
	if !ok || endpoint.isExpired() {
		return false
	}
	return true
}

// DirectInitiation records that the handshake initiation from sender is for
// the owner of target and, if that owner's address is known and not in
// doubt, returns it: the initiation then goes there alone instead of being
// broadcast to every known endpoint.
//
// An address is in doubt once a directed initiation to it has gone
// unanswered for directTimeout (the owner moved, or went away): from then
// on initiations for that key are broadcast until a response arrives.
func (t *ExchangeTable) DirectInitiation(sender uint32, target [32]byte, from net.UDPAddr) (net.UDPAddr, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.cleanup()
	if p, ok := t.peers[sender]; ok {
		p.target = target
		p.hasTarget = true
		t.peers[sender] = p
	}
	k, ok := t.keys[target]
	if !ok || addrEqual(k.addr, from) {
		return net.UDPAddr{}, false
	}
	now := time.Now()
	if k.unansweredSince.IsZero() {
		k.unansweredSince = now
	} else if now.Sub(k.unansweredSince) > t.directTimeout {
		return net.UDPAddr{}, false
	}
	return k.addr, true
}

// RecordResponse notes what a handshake response from sender to receiver
// (the initiator) says about who is who: sender is the owner of the key the
// initiation was for, and receiver owns initiatorKey (the key the response's
// mac1 was made for). Nothing is trusted yet; see ObserveTransport.
func (t *ExchangeTable) RecordResponse(sender, receiver uint32, initiatorKey [32]byte, hasKey bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	r, ok := t.peers[receiver]
	if !ok {
		return
	}
	s, ok := t.peers[sender]
	if !ok {
		return
	}
	if hasKey {
		r.key = initiatorKey
		r.hasKey = true
		t.peers[receiver] = r
	}
	if r.hasTarget {
		s.key = r.target
		s.hasKey = true
		if k, ok := t.keys[r.target]; ok {
			k.unansweredSince = time.Time{}
		}
	}
	s.responder = true
	t.peers[sender] = s
}

// ObserveTransport learns key addresses from transport data sent by sender
// to receiver, arriving from addr (roamed: sender's address just changed).
//
// The initiator only sends transport data once it has verified the
// response, so its first packet, arriving from the address its initiation
// came from, confirms the session: an off-path forger of a response can't
// produce it. From then on every packet keeps the sender's key address
// current, following roaming.
func (t *ExchangeTable) ObserveTransport(receiver, sender uint32, addr net.UDPAddr, roamed bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	r, ok := t.peers[receiver]
	if !ok {
		return
	}
	s, ok := t.peers[sender]
	if !ok {
		return
	}
	if !s.confirmed {
		if !r.responder || roamed {
			return
		}
		r.confirmed = true
		s.confirmed = true
		t.peers[receiver] = r
		t.peers[sender] = s
		if r.hasKey {
			t.learnKey(r.key, r.addr.addr)
		}
	}
	if s.hasKey {
		t.learnKey(s.key, addr)
	}
}

func (t *ExchangeTable) learnKey(key [32]byte, addr net.UDPAddr) {
	expiredAt := time.Now().Add(sessionTTL)
	k, ok := t.keys[key]
	if !ok {
		t.keys[key] = &keyInfo{addr: addr, expiredAt: expiredAt}
		slog.Debug("learned key address", "addr", addr.String())
		return
	}
	if !addrEqual(k.addr, addr) {
		slog.Debug("key address changed", "before", k.addr.String(), "after", addr.String())
		k.addr = addr
	}
	k.expiredAt = expiredAt
}

func addrEqual(a1, a2 net.UDPAddr) bool {
	return a1.Port == a2.Port && a1.IP.Equal(a2.IP) && a1.Zone == a2.Zone
}

func MakeExchangeTable() ExchangeTable {
	return ExchangeTable{
		endpoints:     make(map[string]*endpointInfo),
		peers:         make(map[uint32]peerInfo),
		keys:          make(map[[32]byte]*keyInfo),
		directTimeout: directTimeout,
	}
}
