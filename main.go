// armora-pqprobe: records which TLS key exchange groups an endpoint accepts.
//
// For each target it makes three TLS handshakes:
//  1. hybrid    - the client offers ONLY X25519MLKEM768 (hybrid post-quantum key exchange).
//     A successful handshake proves the server accepts it; a classical fallback
//     is impossible because no classical group is offered.
//  2. classical - the client offers ONLY X25519.
//  3. default   - normal handshake with certificate verification: TLS version, cipher suite,
//     leaf certificate details and chain validity.
//  4. legacy    - one handshake each limited to TLS 1.0 and to TLS 1.1, offering every cipher
//     suite the client knows, to record whether the server still accepts these obsolete versions.
//
// Output: one JSON object per target (JSON Lines) on stdout. The auditor saves the output as
// evidence and uploads it to Armora Assure, where module tls.pq_kex evaluates it.
// The probe only performs TLS handshakes; it sends no HTTP request and no application data.
//
// Usage: pqprobe [-timeout 10s] [-format json|text] [-fail] host[:port] [host[:port] ...]
// Requires Go 1.24+ (crypto/tls with X25519MLKEM768).
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

const toolVersion = "1.2.0"

type groupResult struct {
	Offered  string `json:"offered"`
	Accepted bool   `json:"accepted"`
	Error    string `json:"error,omitempty"`
}

type certInfo struct {
	Subject  string   `json:"subject"`
	Issuer   string   `json:"issuer"`
	DNSNames []string `json:"dns_names,omitempty"`
	NotAfter string   `json:"not_after"`
	KeyType  string   `json:"key_type"`
	KeyBits  int      `json:"key_bits,omitempty"`
	SigAlg   string   `json:"sig_alg"`
}

type defaultResult struct {
	OK          bool      `json:"ok"`
	TLSVersion  string    `json:"tls_version,omitempty"`
	Cipher      string    `json:"cipher,omitempty"`
	ChainValid  bool      `json:"chain_valid"`
	VerifyError string    `json:"verify_error,omitempty"`
	Cert        *certInfo `json:"cert,omitempty"`
	Error       string    `json:"error,omitempty"`
}

type versionResult struct {
	Offered  string `json:"offered"`
	Accepted bool   `json:"accepted"`
	Cipher   string `json:"cipher,omitempty"`
	Error    string `json:"error,omitempty"`
}

type legacyResult struct {
	TLS10 versionResult `json:"tls10"`
	TLS11 versionResult `json:"tls11"`
}

type record struct {
	Tool        string        `json:"tool"`
	ToolVersion string        `json:"tool_version"`
	GoVersion   string        `json:"go_version"`
	Time        string        `json:"time"`
	Target      string        `json:"target"`
	SNI         string        `json:"sni"`
	IP          string        `json:"ip,omitempty"`
	Hybrid      groupResult   `json:"hybrid"`
	Classical   groupResult   `json:"classical"`
	Default     defaultResult `json:"default"`
	Legacy      *legacyResult `json:"legacy,omitempty"`
}

// splitTarget accepts host, host:port, or name@address[:port]. The last form connects to
// address but sends name as SNI, e.g. to test an origin server behind a CDN.
func splitTarget(t string) (host, addr string) {
	if name, rest, ok := strings.Cut(t, "@"); ok {
		_, a := splitTarget(rest)
		return name, a
	}
	if h, p, err := net.SplitHostPort(t); err == nil {
		return h, net.JoinHostPort(h, p)
	}
	return t, net.JoinHostPort(t, "443")
}

func dial(addr string, timeout time.Duration, cfg *tls.Config) (*tls.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, nil
}

func probeGroup(addr, sni string, timeout time.Duration, id tls.CurveID, name string) groupResult {
	r := groupResult{Offered: name}
	cfg := &tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
		// Only the key exchange is measured here; certificate trust is checked in the default handshake.
		InsecureSkipVerify: true,
		CurvePreferences:   []tls.CurveID{id},
	}
	conn, err := dial(addr, timeout, cfg)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	conn.Close()
	r.Accepted = true
	return r
}

func keyInfo(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return c.PublicKeyAlgorithm.String(), 0
	}
}

func certOf(cs tls.ConnectionState) *certInfo {
	if len(cs.PeerCertificates) == 0 {
		return nil
	}
	c := cs.PeerCertificates[0]
	kt, kb := keyInfo(c)
	return &certInfo{
		Subject: c.Subject.String(), Issuer: c.Issuer.String(), DNSNames: c.DNSNames,
		NotAfter: c.NotAfter.UTC().Format(time.RFC3339), KeyType: kt, KeyBits: kb,
		SigAlg: c.SignatureAlgorithm.String(),
	}
}

func probeDefault(addr, sni string, timeout time.Duration) defaultResult {
	r := defaultResult{}
	conn, err := dial(addr, timeout, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS10})
	if err != nil {
		// Repeat without verification so version, cipher and certificate are still recorded.
		r.VerifyError = err.Error()
		conn, err = dial(addr, timeout, &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS10, InsecureSkipVerify: true})
		if err != nil {
			r.Error = err.Error()
			return r
		}
	} else {
		r.ChainValid = true
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	r.OK = true
	r.TLSVersion = tls.VersionName(cs.Version)
	r.Cipher = tls.CipherSuiteName(cs.CipherSuite)
	r.Cert = certOf(cs)
	return r
}

// allSuites lists every cipher suite crypto/tls implements, including those it marks insecure,
// so an old server is not missed only because the client did not offer its suite.
func allSuites() []uint16 {
	var ids []uint16
	for _, c := range tls.CipherSuites() {
		ids = append(ids, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		ids = append(ids, c.ID)
	}
	return ids
}

func probeVersion(addr, sni string, timeout time.Duration, v uint16) versionResult {
	r := versionResult{Offered: tls.VersionName(v)}
	conn, err := dial(addr, timeout, &tls.Config{
		ServerName: sni, MinVersion: v, MaxVersion: v, CipherSuites: allSuites(),
		// Only protocol acceptance is measured; certificate trust is checked in the default handshake.
		InsecureSkipVerify: true,
	})
	if err != nil {
		r.Error = err.Error()
		return r
	}
	defer conn.Close()
	r.Accepted = true
	r.Cipher = tls.CipherSuiteName(conn.ConnectionState().CipherSuite)
	return r
}

// check is one readiness criterion evaluated from a record.
type check struct {
	Name   string
	Pass   bool
	Detail string
}

// evaluate turns a record into the four Armora Assure criteria.
func evaluate(r record) []check {
	cs := []check{{"Post-quantum key exchange (X25519MLKEM768)", r.Hybrid.Accepted, r.Hybrid.Error}}
	cs = append(cs, check{"TLS 1.3", r.Default.OK && r.Default.TLSVersion == "TLS 1.3", r.Default.TLSVersion + r.Default.Error})
	if r.Legacy != nil {
		on := []string{}
		if r.Legacy.TLS10.Accepted {
			on = append(on, "TLS 1.0")
		}
		if r.Legacy.TLS11.Accepted {
			on = append(on, "TLS 1.1")
		}
		d := "TLS 1.0 and 1.1 refused"
		if len(on) > 0 {
			d = "server accepts " + strings.Join(on, " and ")
		}
		if !r.Default.OK {
			d = "not determined: endpoint not reachable"
		}
		cs = append(cs, check{"Obsolete TLS 1.0/1.1 disabled", len(on) == 0 && r.Default.OK, d})
	}
	certOK := r.Default.OK && r.Default.ChainValid
	d := r.Default.VerifyError
	if r.Default.Cert != nil {
		if t, err := time.Parse(time.RFC3339, r.Default.Cert.NotAfter); err == nil && time.Now().After(t) {
			certOK, d = false, "certificate expired "+r.Default.Cert.NotAfter
		} else if certOK {
			d = "valid until " + r.Default.Cert.NotAfter
		}
	}
	return append(cs, check{"Certificate valid", certOK, d})
}

func printText(r record, cs []check) bool {
	all := true
	fmt.Printf("%s", r.SNI)
	if r.IP != "" {
		fmt.Printf(" (%s)", r.IP)
	}
	fmt.Println()
	for _, c := range cs {
		mark := "PASS"
		if !c.Pass {
			mark, all = "FAIL", false
		}
		fmt.Printf("  [%s] %-44s %s\n", mark, c.Name, strings.TrimSpace(c.Detail))
	}
	if all {
		fmt.Println("  => meets post-quantum encryption requirements")
	} else {
		fmt.Println("  => does NOT meet post-quantum encryption requirements")
	}
	return all
}

func main() {
	timeout := flag.Duration("timeout", 10*time.Second, "per-handshake timeout")
	format := flag.String("format", "json", "output format: json (JSON Lines) or text")
	failFlag := flag.Bool("fail", false, "exit with status 1 if any target fails a criterion (for CI)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: %s [-timeout 10s] [-format json|text] [-fail] host[:port] ...\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	enc := json.NewEncoder(os.Stdout)
	failed := false
	for _, t := range flag.Args() {
		t = strings.TrimSpace(t)
		host, addr := splitTarget(t)
		rec := record{
			Tool: "pqprobe", ToolVersion: toolVersion, GoVersion: runtime.Version(),
			Time: time.Now().UTC().Format(time.RFC3339), Target: addr, SNI: host,
		}
		if h, _, err := net.SplitHostPort(addr); err == nil && net.ParseIP(h) != nil {
			rec.IP = h // name@address form: record the address actually tested
		} else if ips, err := net.LookupHost(host); err == nil && len(ips) > 0 {
			rec.IP = ips[0]
		}
		rec.Hybrid = probeGroup(addr, host, *timeout, tls.X25519MLKEM768, "X25519MLKEM768")
		rec.Classical = probeGroup(addr, host, *timeout, tls.X25519, "X25519")
		rec.Default = probeDefault(addr, host, *timeout)
		rec.Legacy = &legacyResult{
			TLS10: probeVersion(addr, host, *timeout, tls.VersionTLS10),
			TLS11: probeVersion(addr, host, *timeout, tls.VersionTLS11),
		}
		cs := evaluate(rec)
		for _, c := range cs {
			if !c.Pass {
				failed = true
			}
		}
		if *format == "text" {
			printText(rec, cs)
			continue
		}
		if err := enc.Encode(rec); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if *failFlag && failed {
		os.Exit(1)
	}
}
