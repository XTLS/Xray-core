package xmc

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
)

const (
	// aesKeyLength is the shared secret length vanilla's Crypt counts its
	// cipher on, and the length an XMC client encrypts.
	aesKeyLength = 16
)

// decryptSharedSecret recovers the AES shared secret and builds its cipher block
// without turning the Encryption Response into a Bleichenbacher oracle.
//
// The wire format is a bare RSA / PKCS#1 v1.5 block, because that is what a
// vanilla client writes (Crypt.encryptUsingKey -> Cipher.getInstance("RSA") ->
// doFinal) and a mask that answered anything else would stop pairing with one.
// Reading it with rsa.DecryptPKCS1v15 and acting on the error - which is what
// this server used to do - lets a peer tell a valid block from an invalid one
// without knowing the key. The key is static (derived from the password) and
// public, so a captured shared secret could then be attacked offline forever.
//
// rsa.DecryptPKCS1v15SessionKey is the RFC 3218 countermeasure, and the one the
// advisory names: a random sixteen-byte secret is chosen first, the block is
// decrypted into it, and the random value survives unless the plaintext is
// exactly sixteen bytes. The padding verdict and the length verdict are folded
// into one constant-time copy, so neither is reported; the private-key operation
// runs on the constant-time FIPS module and the padding scan is branch-free.
// Nothing downstream can branch on the padding either, because a peer that did
// not send a valid block does not learn the secret the server carries on with.
//
// The challenge block is the opposite case and keeps vanilla's behaviour; see
// decryptVerifyToken.
func (c *serverConn) decryptSharedSecret(encryptedSharedSecret []byte) ([]byte, cipher.Block, bool) {
	secret := make([]byte, aesKeyLength)
	if _, err := rand.Read(secret); err != nil {
		return nil, nil, false
	}

	// An error here means the field did not decode to a number below the
	// modulus: it was longer than the modulus, or equal to or above N. Both are
	// properties of the peer's own bytes, not a padding verdict, and the random
	// secret stands either way, so the error is dropped on purpose.
	_ = rsa.DecryptPKCS1v15SessionKey(nil, c.rsaPrivateKey, encryptedSharedSecret, secret)

	// A secret the AES layer cannot use cannot happen here - the buffer is
	// sixteen bytes either way - but the caller must not be able to reach a
	// panic through it, so it folds into the same boolean.
	block, err := newAESCipher(secret)
	if err != nil {
		return nil, nil, false
	}
	return secret, block, true
}

// decryptVerifyToken recovers the challenge block. It is not a secret-bearing
// plaintext: the challenge is the four random bytes the server sent a moment
// ago, so a failed padding here discloses nothing that is not already public.
// Vanilla treats it the same way (ServerboundKeyPacket.isChallengeValid turns
// bad padding into the same protocol error a wrong challenge produces), and the
// outcome is the one difference vanilla draws too: a bad token closes the
// connection before the cipher is installed, a good one fails inside it.
//
// Unlike the shared secret this must return the whole message, because password
// mode carries a password-derived fingerprint after the challenge in the same
// block. rsa.DecryptPKCS1v15 is the right call: its error is the public padding
// verdict vanilla already draws, and its length is not secret.
func decryptVerifyToken(key *rsa.PrivateKey, encryptedVerifyToken []byte) ([]byte, bool) {
	plaintext, err := rsa.DecryptPKCS1v15(nil, key, encryptedVerifyToken)
	if err != nil {
		return nil, false
	}
	return plaintext, true
}

// challengesEqual compares the challenge the server sent with the plaintext the
// peer returned. In password mode the fingerprint follows the challenge in the
// same block, so a longer plaintext that starts with the challenge is a match;
// vanilla compares the whole plaintext, which works there because its client
// sends the challenge alone. The comparison is constant time, and only the
// length check is not, which is public data deciding a public question.
func challengesEqual(want, got []byte) bool {
	if len(got) < len(want) {
		return false
	}
	return subtle.ConstantTimeCompare(want, got[:len(want)]) == 1
}
