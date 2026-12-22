package turnover

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	recordAlert           = 21
	recordHandshake       = 22
	recordApplicationData = 23

	recordHeaderLen = 5
	maxPlaintext    = 16384
)

// A suite describes the record protection of one AEAD cipher suite.
type suite struct {
	version uint16
	hash    func() hash.Hash
	keyLen  int
	ivLen   int // the part of the nonce that comes from the key schedule
	aead    func(key []byte) (cipher.AEAD, error)
}

var suites = map[uint16]suite{
	tls.TLS_AES_128_GCM_SHA256:       {tls.VersionTLS13, sha256.New, 16, 12, newGCM},
	tls.TLS_AES_256_GCM_SHA384:       {tls.VersionTLS13, sha512.New384, 32, 12, newGCM},
	tls.TLS_CHACHA20_POLY1305_SHA256: {tls.VersionTLS13, sha256.New, 32, 12, chacha20poly1305.New},

	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:         {tls.VersionTLS12, sha256.New, 16, 4, newGCM},
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:       {tls.VersionTLS12, sha256.New, 16, 4, newGCM},
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:         {tls.VersionTLS12, sha512.New384, 32, 4, newGCM},
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:       {tls.VersionTLS12, sha512.New384, 32, 4, newGCM},
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:   {tls.VersionTLS12, sha256.New, 32, 12, chacha20poly1305.New},
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: {tls.VersionTLS12, sha256.New, 32, 12, chacha20poly1305.New},
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// A half protects the records of one direction. Its exported fields are the
// state that moves to another process.
type half struct {
	Secret []byte `json:",omitempty"` // TLS 1.3 traffic secret
	Key    []byte `json:",omitempty"` // TLS 1.2 key
	IV     []byte `json:",omitempty"` // TLS 1.2 nonce part from the key block
	Seq    uint64

	suite suite
	aead  cipher.AEAD
	iv    []byte

	nonceBuf [12]byte // reused by every record, as is adBuf
	adBuf    [13]byte
}

// init derives the cipher from the exported fields.
func (h *half) init(id uint16) error {
	s, ok := suites[id]
	if !ok {
		return fmt.Errorf("turnover: unsupported cipher suite 0x%04x", id)
	}
	h.suite = s
	key := h.Key
	h.iv = h.IV
	if s.version == tls.VersionTLS13 {
		if len(h.Secret) != s.hash().Size() {
			return errors.New("turnover: traffic secret has the wrong length")
		}
		var err error
		if key, err = expandLabel(s.hash, h.Secret, "key", s.keyLen); err != nil {
			return err
		}
		if h.iv, err = expandLabel(s.hash, h.Secret, "iv", s.ivLen); err != nil {
			return err
		}
	}
	if len(key) != s.keyLen || len(h.iv) != s.ivLen {
		return errors.New("turnover: record key has the wrong length")
	}
	var err error
	h.aead, err = s.aead(key)
	return err
}

// update moves to the next TLS 1.3 traffic secret (RFC 8446, section 7.2).
func (h *half) update(id uint16) error {
	next, err := expandLabel(h.suite.hash, h.Secret, "traffic upd", h.suite.hash().Size())
	if err != nil {
		return err
	}
	clear(h.Secret)
	h.Secret, h.Seq = next, 0
	return h.init(id)
}

func (h *half) explicitNonceLen() int { return h.aead.NonceSize() - len(h.iv) }

// nonce returns the nonce for the current sequence number. TLS 1.2 AES-GCM
// carries the last eight bytes in the record, so explicit is what the record
// says when reading and nil when writing.
func (h *half) nonce(explicit []byte) []byte {
	nonce := h.nonceBuf[:]
	clear(nonce)
	copy(nonce, h.iv)
	if h.explicitNonceLen() > 0 {
		if explicit != nil {
			copy(nonce[len(h.iv):], explicit)
		} else {
			binary.BigEndian.PutUint64(nonce[len(h.iv):], h.Seq)
		}
		return nonce
	}
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], h.Seq)
	for i, b := range seq {
		nonce[len(nonce)-8+i] ^= b
	}
	return nonce
}

func (h *half) additionalData12(kind byte, length int) []byte {
	ad := binary.BigEndian.AppendUint64(h.adBuf[:0], h.Seq)
	ad = append(ad, kind, 3, 3)
	return binary.BigEndian.AppendUint16(ad, uint16(length))
}

var errSequence = errors.New("turnover: record sequence number exhausted")

// seal appends one protected record holding payload to dst.
func (h *half) seal(dst []byte, kind byte, payload []byte) ([]byte, error) {
	if h.Seq == math.MaxUint64 {
		return dst, errSequence
	}
	nonce := h.nonce(nil)
	overhead := h.aead.Overhead()
	dst = slices.Grow(dst, recordHeaderLen+len(nonce)+len(payload)+1+overhead)
	start := len(dst)
	// The plaintext is encrypted where it lies, right behind the header.
	if h.suite.version == tls.VersionTLS13 {
		dst = append(dst, recordApplicationData, 3, 3)
		dst = binary.BigEndian.AppendUint16(dst, uint16(len(payload)+1+overhead))
		header := dst[start:]
		dst = append(append(dst, payload...), kind)
		body := start + recordHeaderLen
		dst = h.aead.Seal(dst[:body], nonce, dst[body:], header)
	} else {
		explicit := h.explicitNonceLen()
		dst = append(dst, kind, 3, 3)
		dst = binary.BigEndian.AppendUint16(dst, uint16(explicit+len(payload)+overhead))
		dst = append(dst, nonce[len(nonce)-explicit:]...)
		body := len(dst)
		dst = append(dst, payload...)
		dst = h.aead.Seal(dst[:body], nonce, dst[body:], h.additionalData12(kind, len(payload)))
	}
	h.Seq++
	return dst, nil
}

// open decrypts one whole record in place.
func (h *half) open(record []byte) (kind byte, payload []byte, err error) {
	if h.Seq == math.MaxUint64 {
		return 0, nil, errSequence
	}
	header, body := record[:recordHeaderLen], record[recordHeaderLen:]
	if h.suite.version == tls.VersionTLS13 {
		if header[0] != recordApplicationData {
			return 0, nil, alertError(alertUnexpectedMessage)
		}
		inner, err := h.aead.Open(body[:0], h.nonce(nil), body, header)
		if err != nil {
			return 0, nil, alertError(alertBadRecordMAC)
		}
		h.Seq++
		end := len(inner)
		for end > 0 && inner[end-1] == 0 {
			end--
		}
		if end == 0 {
			return 0, nil, alertError(alertUnexpectedMessage)
		}
		kind, payload = inner[end-1], inner[:end-1]
	} else {
		explicit := h.explicitNonceLen()
		if len(body) < explicit+h.aead.Overhead() {
			return 0, nil, alertError(alertBadRecordMAC)
		}
		nonce := h.nonce(nil)
		if explicit > 0 {
			nonce = h.nonce(body[:explicit])
		}
		body = body[explicit:]
		ad := h.additionalData12(header[0], len(body)-h.aead.Overhead())
		payload, err = h.aead.Open(body[:0], nonce, body, ad)
		if err != nil {
			return 0, nil, alertError(alertBadRecordMAC)
		}
		h.Seq++
		kind = header[0]
	}
	if len(payload) > maxPlaintext {
		return 0, nil, alertError(alertRecordOverflow)
	}
	return kind, payload, nil
}

func (h *half) wipe() {
	clear(h.Secret)
	clear(h.Key)
	clear(h.IV)
	clear(h.iv)
	h.aead = nil
}

// expandLabel is HKDF-Expand-Label with an empty context (RFC 8446, section 7.1).
func expandLabel(h func() hash.Hash, secret []byte, label string, length int) ([]byte, error) {
	label = "tls13 " + label
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	info = append(info, byte(len(label)))
	info = append(info, label...)
	info = append(info, 0)
	return hkdf.Expand(h, secret, string(info), length)
}

// prf12 is the TLS 1.2 pseudorandom function (RFC 5246, section 5).
func prf12(h func() hash.Hash, secret []byte, label string, seed []byte, length int) []byte {
	seed = append([]byte(label), seed...)
	mac := func(parts ...[]byte) []byte {
		m := hmac.New(h, secret)
		for _, p := range parts {
			m.Write(p)
		}
		return m.Sum(nil)
	}
	var out []byte
	for a := mac(seed); len(out) < length; a = mac(a) {
		out = append(out, mac(a, seed)...)
	}
	return out[:length]
}

const (
	alertCloseNotify       = 0
	alertUnexpectedMessage = 10
	alertBadRecordMAC      = 20
	alertRecordOverflow    = 22
	alertInternalError     = 80
	alertUserCanceled      = 90
)

// An alertError is a protocol violation by the peer, reported to it with the
// alert of that number.
type alertError byte

func (a alertError) Error() string {
	return "turnover: " + tls.AlertError(a).Error()
}
