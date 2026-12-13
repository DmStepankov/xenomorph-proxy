// Reality client: a uTLS ClientHello with authentication embedded in it.
// Implemented per the REALITY format (see xtls/reality and Xray-core):
//   - ephemeral X25519 -> shared with the server's public key -> authKey
//   - authKey = HKDF-SHA256(shared, salt=client_random[:20], "REALITY", 32)
//   - session_id[0:4] = client version (for the server's minClientVer)
//   - session_id[4:8] = unix time
//   - session_id[8:8+len(shortId)] = shortId
//   - session_id[16:32] = AES-GCM(authKey).Seal(session_id[0:16],
//     nonce=client_random[20:], aad=raw ClientHello)
//   - the server certificate is verified: ed25519 signature == HMAC-SHA512(authKey, pubkey)
//
// Difference from Xray: on receiving a "genuine" certificate (MITM/redirect)
// we do not fall back to crawler mode; we tear down the connection with an error.
package outputs

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"
)

// realityClientVersion — the version reported to the server in session_id[0:4],
// as x.y.z components. The user's server has minClientVer="1.0.0"
// (set explicitly — a known trap of Xray 26.7.11+); 1.0.1 passes the check.
var realityClientVersion = [3]byte{1, 0, 1}

// utlsFingerprint maps a config fingerprint name to a utls ClientHelloID.
func utlsFingerprint(name string) utls.ClientHelloID {
	switch name {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "android":
		return utls.HelloAndroid_11_OkHttp
	case "edge":
		return utls.HelloEdge_Auto
	case "random":
		return utls.HelloRandomized
	case "", "chrome":
		return utls.HelloChrome_Auto
	default:
		return utls.HelloChrome_Auto
	}
}

// realityConfig — Reality handshake parameters.
type realityConfig struct {
	PublicKey   []byte // 32 bytes, base64 from config
	ShortID     []byte // up to 8 bytes, hex from config
	ServerName  string
	Fingerprint string

	// ClientHello fragmentation (normalized values, always > 0):
	FragmentSize  int
	FragmentDelay time.Duration
}

// CH fragmentation defaults — the single source of truth (compatible with the
// earlier behavior, when the parameters were hardcoded).
const (
	defaultFragmentSize  = 256                   // bytes per chunk
	defaultFragmentDelay = 15 * time.Millisecond // pause between chunks
)

// normalizeFragmentSize/Delay — config values → normalized ones
// (size ≤ 0 and delay < 0 = default; a negative delay — a config error).
func normalizeFragmentSize(size int) int {
	if size <= 0 {
		return defaultFragmentSize
	}
	return size
}

func normalizeFragmentDelay(delay time.Duration) time.Duration {
	if delay <= 0 {
		return defaultFragmentDelay
	}
	return delay
}

func parseRealityConfig(publicKeyB64, shortIDHex, serverName, fingerprint string) (*realityConfig, error) {
	pub, err := base64.RawStdEncoding.DecodeString(publicKeyB64)
	if err != nil {
		// also accept standard padding
		pub, err = base64.StdEncoding.DecodeString(publicKeyB64)
		if err != nil {
			return nil, fmt.Errorf("public_key: неверный base64: %w", err)
		}
	}
	if len(pub) != 32 {
		return nil, fmt.Errorf("public_key: ожидалось 32 байта, получено %d", len(pub))
	}
	sid, err := decodeHex(shortIDHex)
	if err != nil {
		return nil, fmt.Errorf("short_id: %w", err)
	}
	if len(sid) > 8 {
		return nil, fmt.Errorf("short_id: максимум 8 байт, получено %d", len(sid))
	}
	return &realityConfig{
		PublicKey:   pub,
		ShortID:     sid,
		ServerName:  serverName,
		Fingerprint: fingerprint,
	}, nil
}

func decodeHex(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		s = "0" + s
	}
	out := make([]byte, len(s)/2)
	_, err := fmt.Sscanf(s, "%x", &out)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// realityHandshake performs TLS 1.3 with REALITY authentication over rawConn.
// Returns an encrypted connection ready for VLESS.
//
// The ClientHello is sent in chunks (analogous to the xray clients' policy
// fragment); the parameters come from the plugin config (fragment.size/fragment.delay,
// defaults 256B/15ms): a monolithic CH (safari/chrome-auto ~0.5–1.8KB) on paths
// with TSPU and in narrow tunnels (tailnet MTU 1280) causes IP-fragment loss and
// 10-second retransmissions; fragmentation fixes both.
func realityHandshake(ctx context.Context, rawConn net.Conn, rc *realityConfig) (*utls.UConn, error) {
	var authKey []byte
	verified := false

	ucfg := &utls.Config{
		ServerName:             rc.ServerName,
		InsecureSkipVerify:     true, // verification is done in VerifyPeerCertificate
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("reality: пустая цепочка сертификатов")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if ok && authKey != nil {
				mac := hmac.New(sha512.New, authKey)
				mac.Write(pub)
				if bytes.Equal(mac.Sum(nil), cert.Signature) {
					verified = true
					return nil
				}
			}
			// a genuine chain => we were redirected to the real target / MITM likely —
			// verify normally to produce a clear error
			return cert.VerifyHostname(rc.ServerName)
		},
	}

	uconn := utls.UClient(&fragmentFirstWrite{Conn: rawConn, size: rc.FragmentSize, delay: rc.FragmentDelay}, ucfg, utlsFingerprint(rc.Fingerprint))
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("reality: build handshake: %w", err)
	}

	hello := uconn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId) // fixed Session ID position in the ClientHello
	hello.SessionId[0] = realityClientVersion[0]
	hello.SessionId[1] = realityClientVersion[1]
	hello.SessionId[2] = realityClientVersion[2]
	hello.SessionId[3] = 0 // reserved
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
	copy(hello.SessionId[8:], rc.ShortID)

	serverPub, err := ecdh.X25519().NewPublicKey(rc.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("reality: public_key: %w", err)
	}
	ecdhe := uconn.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		ecdhe = uconn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
	}
	if ecdhe == nil {
		return nil, fmt.Errorf("reality: отпечаток %q не содержит TLS 1.3 key share", rc.Fingerprint)
	}
	shared, err := ecdhe.ECDH(serverPub)
	if err != nil {
		return nil, fmt.Errorf("reality: ECDH: %w", err)
	}
	authKey, err = hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32)
	if err != nil {
		return nil, fmt.Errorf("reality: hkdf: %w", err)
	}

	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)

	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("reality: handshake: %w", err)
	}
	if !verified {
		return nil, fmt.Errorf("reality: получен настоящий сертификат цели (MITM/редирект/неверный public_key)")
	}
	return uconn, nil
}

// fragmentFirstWrite splits the FIRST record (the ClientHello) into chunks of ≤size;
// subsequent records (Finished and the relay) go through as-is. This is TCP
// segmentation of a single TLS record, not record splitting — the server sees
// the same byte stream as an xray client with policy fragment. size/delay come
// from the plugin config (the fragment section), defaults 256B/15ms.
type fragmentFirstWrite struct {
	net.Conn
	size      int
	delay     time.Duration
	splitDone bool
}

func (c *fragmentFirstWrite) Write(p []byte) (int, error) {
	if c.splitDone || len(p) <= c.size {
		c.splitDone = true
		return c.Conn.Write(p)
	}
	c.splitDone = true
	n := 0
	for off := 0; off < len(p); off += c.size {
		end := off + c.size
		if end > len(p) {
			end = len(p)
		}
		k, err := c.Conn.Write(p[off:end])
		n += k
		if err != nil {
			return n, err
		}
		// pause between chunks — same as xray policy fragment (default 15ms)
		if end < len(p) {
			time.Sleep(c.delay)
		}
	}
	return n, nil
}
