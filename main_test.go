package main

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func server(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	s.TLS = cfg
	s.StartTLS()
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "https://")
}

func TestHybridServer(t *testing.T) {
	addr := server(t, &tls.Config{}) // Go defaults include X25519MLKEM768
	h := probeGroup(addr, "example.com", 5*time.Second, tls.X25519MLKEM768, "X25519MLKEM768")
	c := probeGroup(addr, "example.com", 5*time.Second, tls.X25519, "X25519")
	if !h.Accepted || !c.Accepted {
		t.Fatalf("hybrid=%+v classical=%+v", h, c)
	}
	d := probeDefault(addr, "example.com", 5*time.Second)
	if !d.OK || d.TLSVersion != "TLS 1.3" || d.ChainValid || d.Cert == nil {
		t.Fatalf("default=%+v (test cert is self-signed, chain must be invalid)", d)
	}
}

func TestClassicalOnlyServer(t *testing.T) {
	addr := server(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	h := probeGroup(addr, "example.com", 5*time.Second, tls.X25519MLKEM768, "X25519MLKEM768")
	c := probeGroup(addr, "example.com", 5*time.Second, tls.X25519, "X25519")
	if h.Accepted || !c.Accepted {
		t.Fatalf("hybrid=%+v classical=%+v", h, c)
	}
}

func TestSplitTarget(t *testing.T) {
	cases := map[string][2]string{
		"example.lv":               {"example.lv", "example.lv:443"},
		"example.lv:8443":          {"example.lv", "example.lv:8443"},
		"example.lv@10.0.0.5":      {"example.lv", "10.0.0.5:443"},
		"example.lv@10.0.0.5:8443": {"example.lv", "10.0.0.5:8443"},
	}
	for in, want := range cases {
		h, a := splitTarget(in)
		if h != want[0] || a != want[1] {
			t.Errorf("%s -> %s %s, want %v", in, h, a, want)
		}
	}
}

func TestTLS12OnlyServer(t *testing.T) {
	addr := server(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	h := probeGroup(addr, "example.com", 5*time.Second, tls.X25519MLKEM768, "X25519MLKEM768")
	d := probeDefault(addr, "example.com", 5*time.Second)
	if h.Accepted || d.TLSVersion != "TLS 1.2" {
		t.Fatalf("hybrid=%+v default=%+v", h, d)
	}
}

func TestLegacyVersions(t *testing.T) {
	old := server(t, &tls.Config{MinVersion: tls.VersionTLS10})
	r10 := probeVersion(old, "example.com", 5*time.Second, tls.VersionTLS10)
	r11 := probeVersion(old, "example.com", 5*time.Second, tls.VersionTLS11)
	if !r10.Accepted || !r11.Accepted {
		t.Fatalf("server allowing TLS 1.0: tls10=%+v tls11=%+v", r10, r11)
	}
	modern := server(t, &tls.Config{MinVersion: tls.VersionTLS12})
	m10 := probeVersion(modern, "example.com", 5*time.Second, tls.VersionTLS10)
	m11 := probeVersion(modern, "example.com", 5*time.Second, tls.VersionTLS11)
	if m10.Accepted || m11.Accepted {
		t.Fatalf("TLS 1.2+ server: tls10=%+v tls11=%+v", m10, m11)
	}
}
