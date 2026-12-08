# pqprobe

**Is your website ready for post-quantum encryption?** `pqprobe` checks any HTTPS endpoint against four criteria in a few seconds:

| Criterion | What is checked |
|---|---|
| Post-quantum key exchange | The server accepts the hybrid key exchange **X25519MLKEM768** (ML-KEM-768 + X25519) |
| TLS 1.3 | A normal connection negotiates TLS 1.3 |
| Obsolete versions disabled | The server refuses TLS 1.0 and TLS 1.1 |
| Certificate valid | The certificate chain verifies and has not expired |

Data encrypted today with classical key exchange can be recorded now and decrypted later, once a large enough quantum computer exists ("harvest now, decrypt later"). Hybrid post-quantum key exchange protects that traffic today, and every current major browser already supports it. In most cases the server is the missing piece.

`pqprobe` performs only TLS handshakes, the same as a browser opening the site. It sends no HTTP requests and no application data.

## Install

```sh
go install github.com/Cyberfort-AI/pqprobe@latest
```

Requires Go 1.24 or newer, whose `crypto/tls` implements X25519MLKEM768. Prebuilt binaries are attached to each release.

## Use

```sh
pqprobe -format text example.com api.example.com:8443
```

Example output (illustrative):

```
example.com (93.184.215.14)
  [FAIL] Post-quantum key exchange (X25519MLKEM768)   remote error: tls: handshake failure
  [PASS] TLS 1.3                                      TLS 1.3
  [PASS] Obsolete TLS 1.0/1.1 disabled                TLS 1.0 and 1.1 refused
  [PASS] Certificate valid                            valid until 2027-02-20T23:59:59Z
  => does NOT meet post-quantum encryption requirements
```

| Flag | Meaning |
|---|---|
| `-format json` | One JSON object per target (JSON Lines), the default; suited to evidence files and scripts |
| `-format text` | Readable summary per target |
| `-fail` | Exit with status 1 if any target fails a criterion, for CI pipelines |
| `-timeout 10s` | Per-handshake timeout |

A target can be `host`, `host:port`, or `name@address:port` to test one address of a load-balanced name while sending the right SNI.

### How the key exchange is tested

The probe makes separate handshakes, so a result cannot be masked by fallback:

1. **hybrid**: the client offers *only* X25519MLKEM768. Success proves the server accepts it.
2. **classical**: the client offers only X25519.
3. **default**: a normal handshake with certificate verification, recording the TLS version, cipher suite and certificate.
4. **legacy**: handshakes limited to TLS 1.0 and to TLS 1.1, offering every cipher suite Go implements.

## GitHub Action

```yaml
- uses: Cyberfort-AI/pqprobe@v1
  with:
    targets: example.com api.example.com
    fail: true
```

## Fixing a failing result

- **Cloudflare**: hybrid post-quantum key exchange is on by default for visitors; set *Minimum TLS Version* to 1.2.
- **nginx / Apache**: build against **OpenSSL 3.5 or newer**, which includes ML-KEM; on nginx include `X25519MLKEM768` in `ssl_ecdh_curve`, and drop `TLSv1` and `TLSv1.1` from `ssl_protocols` / `SSLProtocol`.
- **Go services**: Go 1.24+ offers X25519MLKEM768 by default.

## Deadlines

- **US**: NIST IR 8547 deprecates quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035.
- **EU**: the Coordinated Implementation Roadmap asks Member States to start the transition by the end of 2026 and to migrate high-risk use cases by the end of 2030.
- **UK**: the NCSC sets discovery and planning by 2028, priority migration by 2031 and complete migration by 2035.

## Continuous monitoring

`pqprobe` is the engine behind the free test and the continuous monitoring in [Armora Assure](https://assure.cyberfort.systems), where results are signed, kept in a tamper-evident audit ledger and can be shown with a public compliance seal.

## License

Apache License 2.0. © Cyberfort.
