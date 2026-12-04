// Minecraft stream cipher
package xmc

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"io"
	"sync"
)

type cryptoStream struct {
	stream cipher.Stream
	r      io.Reader
	w      io.Writer
	mu     sync.Mutex
}

func newCryptoReader(r io.Reader, sharedSecret []byte) (*cryptoStream, error) {
	blockCipher, err := newAESCipher(sharedSecret)
	if err != nil {
		return nil, err
	}

	stream := newCFB8Decrypt(blockCipher, sharedSecret)

	return &cryptoStream{stream: stream, r: r}, nil
}

func newAESCipher(sharedSecret []byte) (cipher.Block, error) {
	blockCipher, err := aes.NewCipher(sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	return blockCipher, nil
}

// newCryptoReaderWithBlock is newCryptoReader for a caller that already holds
// the cipher block, so the key stays in the caller's hands until it installs the
// stream.
func newCryptoReaderWithBlock(r io.Reader, blockCipher cipher.Block, sharedSecret []byte) *cryptoStream {
	return &cryptoStream{stream: newCFB8Decrypt(blockCipher, sharedSecret), r: r}
}

// newCryptoWriterWithBlock is newCryptoWriter for a caller that already holds
// the cipher block.
func newCryptoWriterWithBlock(w io.Writer, blockCipher cipher.Block, sharedSecret []byte) *cryptoStream {
	return &cryptoStream{stream: newCFB8Encrypt(blockCipher, sharedSecret), w: w}
}

func (c *cryptoStream) Read(b []byte) (int, error) {
	if c.r == nil {
		panic("read on a write-only crypto stream")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	n, err := c.r.Read(b)
	if n > 0 {
		c.stream.XORKeyStream(b[:n], b[:n])
	}
	if err != nil {
		if err == io.EOF {
			return n, io.EOF
		}
		return n, fmt.Errorf("crypto reader: read: %w", err)
	}

	return n, nil
}

func newCryptoWriter(w io.Writer, sharedSecret []byte) (*cryptoStream, error) {
	blockCipher, err := newAESCipher(sharedSecret)
	if err != nil {
		return nil, err
	}

	stream := newCFB8Encrypt(blockCipher, sharedSecret)

	return &cryptoStream{stream: stream, w: w}, nil
}

func (c *cryptoStream) Write(b []byte) (int, error) {
	if c.w == nil {
		panic("write on a read-only crypto stream")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	encrypted := make([]byte, len(b))
	c.stream.XORKeyStream(encrypted, b)

	if err := writeFull(c.w, encrypted); err != nil {
		return 0, fmt.Errorf("crypto writer: write: %w", err)
	}

	return len(b), nil
}
