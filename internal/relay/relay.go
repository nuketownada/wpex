package relay

import (
	"context"
	"fmt"
	"github.com/weiiwang01/wpex/internal/analyzer"
	"golang.org/x/time/rate"
	"log"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"
)

type udpPacket struct {
	addr        net.Addr
	data        []byte
	source      net.Addr
	isBroadcast bool
}

type Relay struct {
	send     chan udpPacket
	analyzer *analyzer.WireguardAnalyzer
	limit    *rate.Limiter
}

func (r *Relay) relay(conn *net.UDPConn) {
	buf := make([]byte, 65536)
	for {
		n, remoteAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			slog.Error("error while receiving UDP packet", "error", err.Error(), "addr", remoteAddr)
			continue
		}
		packet := buf[:n]
		peers, send := r.analyzer.Analyse(packet, *remoteAddr)
		for _, peer := range peers {
			if len(peers) > 1 {
				if !r.limit.Allow() {
					slog.Warn("broadcast rate limit exceeded", "src", remoteAddr.String(), "dst", peer.String())
					continue
				}
			}
			_, err := conn.WriteToUDP(send, &peer)
			if err != nil {
				slog.Error("error while sending UDP packet", "error", err.Error(), "addr", peer.String())
			}
		}
	}
}

// Start starts the wireguard packet relay server. loadKeys returns the
// allowed public keys; it is called once now (failure is fatal) and again
// on every SIGHUP, when a failure keeps the keys already in use.
func Start(address string, loadKeys func() ([][]byte, error), broadcastLimit *rate.Limiter) {
	publicKeys, err := loadKeys()
	if err != nil {
		log.Fatal(fmt.Sprintf("failed to load allowed keys: %s", err))
	}
	slog.Info("server listening", "addr", address, "allowed_keys", len(publicKeys))
	var lc = net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var opErr error
			if err := c.Control(func(fd uintptr) { opErr = control(fd) }); err != nil {
				return err
			}
			return opErr
		},
	}
	relay := Relay{
		send:     make(chan udpPacket),
		analyzer: analyzer.MakeWireguardAnalyzer(publicKeys),
		limit:    broadcastLimit,
	}
	// Reloading swaps the allowlist only; the exchange table, and with it
	// every relayed session, is kept.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			keys, err := loadKeys()
			if err != nil {
				slog.Error("reload failed, keeping the current allowed keys", "error", err.Error())
				continue
			}
			if len(keys) == 0 && len(publicKeys) > 0 {
				slog.Error("reload failed, keeping the current allowed keys", "error", "no keys (refusing to relay for anyone)")
				continue
			}
			relay.analyzer.SetPubkeys(keys)
			slog.Info("reloaded allowed keys", "allowed_keys", len(keys))
		}
	}()
	for i := 0; i < runtime.NumCPU(); i++ {
		l, err := lc.ListenPacket(context.Background(), "udp", address)
		if err != nil {
			log.Fatal(fmt.Sprintf("failed to listen on %s: %s", address, err))
		}
		conn := l.(*net.UDPConn)
		go relay.relay(conn)
	}
	select {}
}
