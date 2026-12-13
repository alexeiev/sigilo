package secretproto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"unicode/utf8"
)

const aad = "sigilo:v1"

// Seal encrypts client-side, with a different key and nonce for each call.
func Seal(plaintext []byte) (Envelope, [32]byte, error) {
	var key [32]byte
	if !validText(plaintext) {
		return Envelope{}, key, ErrInvalid
	}
	var nonce [12]byte
	rand.Read(key[:])
	rand.Read(nonce[:])
	return sealWith(plaintext, key, nonce), key, nil
}

func sealWith(plaintext []byte, key [32]byte, nonce [12]byte) Envelope {
	sealed := gcm(key).Seal(nil, nonce[:], plaintext, []byte(aad))
	return Envelope{Version: 1, Algorithm: "AES-256-GCM", Nonce: base64URL.EncodeToString(nonce[:]),
		Ciphertext: base64URL.EncodeToString(sealed)}
}

// Open returns only fully authenticated and valid UTF-8 plaintext.
func Open(envelope Envelope, key [32]byte) ([]byte, error) {
	if err := envelope.Validate(MaxPlaintext); err != nil {
		return nil, err
	}
	nonce, _ := decode(envelope.Nonce)
	sealed, _ := decode(envelope.Ciphertext)
	plaintext, err := gcm(key).Open(nil, nonce, sealed, []byte(aad))
	if err != nil || !validText(plaintext) {
		clear(plaintext)
		return nil, ErrInvalid
	}
	return plaintext, nil
}

func gcm(key [32]byte) cipher.AEAD {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm
}

func validText(text []byte) bool {
	return len(text) > 0 && len(text) <= MaxPlaintext && utf8.Valid(text)
}
