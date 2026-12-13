// Reality-клиент: uTLS ClientHello с вживлённой аутентификацией.
// Реализовано по формату REALITY (см. xtls/reality и Xray-core):
//   - ephemeral X25519 -> shared с серверным публичным ключом -> authKey
//   - authKey = HKDF-SHA256(shared, salt=client_random[:20], "REALITY", 32)
//   - session_id[0:4] = версия клиента (для серверного minClientVer)
//   - session_id[4:8] = unix-время
//   - session_id[8:8+len(shortId)] = shortId
//   - session_id[16:32] = AES-GCM(authKey).Seal(session_id[0:16],
//     nonce=client_random[20:], aad=raw ClientHello)
//   - серверный сертификат проверяется: ed25519-подпись == HMAC-SHA512(authKey, pubkey)
//
// Отличие от Xray: при получении «настоящего» сертификата (MITM/редирект) не
// переходим в режим краулера, а разрываем соединение с ошибкой.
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

// realityClientVersion — версия, сообщаемая серверу в session_id[0:4].
// Возвращает x.y.z покомпонентно. Сервер пользователя имеет minClientVer="1.0.0"
// (задан явно — известная ловушка Xray 26.7.11+), 1.0.1 проходит проверку.
var realityClientVersion = [3]byte{1, 0, 1}

// utlsFingerprint сопоставляет имя отпечатка конфига с ClientHelloID utls.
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

// realityConfig — параметры Reality-рукопожатия.
type realityConfig struct {
	PublicKey   []byte // 32 байта, base64 из конфига
	ShortID     []byte // до 8 байт, hex из конфига
	ServerName  string
	Fingerprint string

	// Дробление ClientHello (нормализованные значения, всегда > 0):
	FragmentSize  int
	FragmentDelay time.Duration
}

// Дефолты дробления CH — единая точка истины (совместимы с прежним
// поведением, когда параметры были зашиты).
const (
	defaultFragmentSize  = 256                   // байт на кусок
	defaultFragmentDelay = 15 * time.Millisecond // пауза между кусками
)

// normalizeFragmentSize/​Delay — значения конфига → нормализованные
// (size ≤ 0 и delay < 0 = дефолт; отрицательный delay — ошибка конфига).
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
		// допускаем и стандартный паддинг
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

// realityHandshake выполняет TLS 1.3 с REALITY-аутентификацией поверх rawConn.
// Возвращает готовый к VLESS зашифрованный коннект.
//
// ClientHello дробится на куски (аналог policy fragment у xray-клиентов),
// параметры — из конфига плагина (fragment.size/fragment.delay, дефолт 256B/15ms):
// монолитный CH (safari/chrome-auto ~0.5–1.8КБ) на путях с ТСПУ и в узких
// туннелях (tailnet MTU 1280) вызывает потерю IP-фрагментов и 10-секундные
// ретрансмиссии; дробление лечит оба случая.
func realityHandshake(ctx context.Context, rawConn net.Conn, rc *realityConfig) (*utls.UConn, error) {
	var authKey []byte
	verified := false

	ucfg := &utls.Config{
		ServerName:             rc.ServerName,
		InsecureSkipVerify:     true, // проверка выполняется в VerifyPeerCertificate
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
			// настоящая цепочка => нас перенаправили на цель/вероятен MITM —
			// проверяем стандартно, чтобы отдать внятную ошибку
			return cert.VerifyHostname(rc.ServerName)
		},
	}

	uconn := utls.UClient(&fragmentFirstWrite{Conn: rawConn, size: rc.FragmentSize, delay: rc.FragmentDelay}, ucfg, utlsFingerprint(rc.Fingerprint))
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("reality: build handshake: %w", err)
	}

	hello := uconn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId) // фиксированное место Session ID в ClientHello
	hello.SessionId[0] = realityClientVersion[0]
	hello.SessionId[1] = realityClientVersion[1]
	hello.SessionId[2] = realityClientVersion[2]
	hello.SessionId[3] = 0 // зарезервировано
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

// fragmentFirstWrite режет ПЕРВУЮ запись (ClientHello) на куски ≤size;
// последующие записи (Finished и релей) идут как есть. Это TCP-сегментация
// одного TLS-записи, а не разбиение на записи — сервер видит тот же байтовый
// поток, что и xray-клиент с policy fragment. size/delay приходят из конфига
// плагина (секция fragment), дефолты 256B/15ms.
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
		// пауза между кусками — как у xray policy fragment (дефолт 15мс)
		if end < len(p) {
			time.Sleep(c.delay)
		}
	}
	return n, nil
}
