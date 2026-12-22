package ldapAuth

import (
	"bytes"
	"context"
	ber "github.com/go-asn1-ber/asn1-ber"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// A loopback LDAP peer. Negative results close the socket without a BindResponse.
func bindPeer(t *testing.T, codes []int, allow []string, want int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var calls int32
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			i := int(atomic.AddInt32(&calls, 1)) - 1
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				var buf [512]byte
				if _, e := c.Read(buf[:]); e != nil || i >= len(codes) {
					return
				}
				if codes[i] == -2 {
					c.Read(buf[:])
					return
				}
				if codes[i] >= 0 {
					c.Write([]byte{0x30, 12, 2, 1, 1, 0x61, 7, 10, 1, byte(codes[i]), 4, 0, 4, 0})
					c.Read(buf[:])
				}
			}()
		}
	}()
	cfg := CreateConfig()
	cfg.BindTimeoutMs = 250
	cfg.AllowedUsers = allow
	cfg.ServerList = []LdapServerConfig{{URL: "ldap://127.0.0.1", Port: uint16(ln.Addr().(*net.TCPAddr).Port)}}
	h, err := New(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }), cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.SetBasicAuth("alice", "fixture")
	w := httptest.NewRecorder()
	start := time.Now()
	h.ServeHTTP(w, r)
	if w.Code != want || int(atomic.LoadInt32(&calls)) != len(codes) || (w.Header().Get("WWW-Authenticate") != "") != (want == 401) || time.Since(start) > 2*time.Second {
		t.Errorf("status=%d attempts=%d elapsed=%v", w.Code, atomic.LoadInt32(&calls), time.Since(start))
	}
}

func TestNoSharedFallbackKey(t *testing.T) {
	t.Setenv("LDAP_AUTH_CACHE_KEY_FILE", "missing-test-file")
	t.Setenv("LDAP_AUTH_CACHE_KEY", "")
	cfg := CreateConfig()
	_, err := New(context.Background(), http.NotFoundHandler(), cfg, "test")
	if err != nil || cfg.CacheKey != "" {
		t.Fatal("expected random session key fallback")
	}
}
func TestRejectMismatchedResponse(t *testing.T) {
	for _, packet := range [][]byte{
		{48, 12, 2, 1, 2, 97, 7, 10, 1, 0, 4, 0, 4, 0},  // wrong message ID
		{48, 12, 2, 1, 1, 101, 7, 10, 1, 0, 4, 0, 4, 0}, // not a BindResponse
		{48, 11, 2, 1, 1, 97, 6, 10, 0, 4, 0, 4, 0},     // empty result code
	} {
		p, err := ber.ReadPacket(bytes.NewReader(packet))
		if err == nil && bindResult(p) == nil {
			t.Errorf("accepted malformed response %x", packet)
		}
	}
}

func TestRecovery(t *testing.T)    { bindPeer(t, []int{-1, 0}, nil, 204) }
func TestDeadline(t *testing.T)    { bindPeer(t, []int{-2, 0}, nil, 204) }
func TestUnavailable(t *testing.T) { bindPeer(t, []int{-1, -1}, nil, 503) }
func TestForbidden(t *testing.T)   { bindPeer(t, []int{0}, []string{"bob"}, 403) }
func TestRejected(t *testing.T)    { bindPeer(t, []int{49}, nil, 401) }
