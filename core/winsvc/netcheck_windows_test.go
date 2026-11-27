//go:build windows

package winsvc

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestSystemProbesLoopback — шаги проверки Windows на loopback: TCP к своему слушателю, отказ на закрытый порт, ICMP
// echo к 127.0.0.1 (IcmpSendEcho: разбор ответа и кода состояния).
func TestSystemProbesLoopback(t *testing.T) {
	var p systemProbes
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort(ln.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.Dial(ctx, addr); err != nil {
		t.Fatalf("dial own listener: %v", err)
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	err = p.Dial(ctx, addr)
	if k := tcpKind(err); k != "refused" {
		t.Errorf("dial a closed port: %v (%s), want refused", err, k)
	}
	pctx, pcancel := context.WithTimeout(context.Background(), DirectPingTimeout)
	defer pcancel()
	if err := p.Ping(pctx, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Errorf("icmp to 127.0.0.1: %v", err)
	}
	addrs, err := p.Lookup(ctx, "localhost")
	if err != nil || len(addrs) == 0 {
		t.Errorf("lookup localhost: %v %v", addrs, err)
	}
}
