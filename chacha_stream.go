//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

const (
	BuiltinCryptoProvider = "GoChaCha20"

	opensslSaltMagic = "Salted__"
	opensslSaltLen   = 8
	opensslHeaderLen = 16
	pbkdf2IterCount  = 100000
)

type chaChaVariant int

const (
	chaChaVariantAutoZstd chaChaVariant = iota
	chaChaVariantEVP16
	chaChaVariantDJB8
)

func isZstdFrameMagic(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	if b[0] == 0x28 && b[1] == 0xb5 && b[2] == 0x2f && b[3] == 0xfd {
		return true
	}
	return (b[0]&0xf0) == 0x50 && b[1] == 0x2a && b[2] == 0x4d && b[3] == 0x18
}

// deriveOpenSSLChaChaKeyIV derives the 32-byte ChaCha20 key and 16-byte IV matching
// `openssl enc -chacha20 -pbkdf2 -iter 100000 -salt` and LibreSSL `-chacha`.
func deriveOpenSSLChaChaKeyIV(secret, salt []byte) ([32]byte, [16]byte, error) {
	var key [32]byte
	var iv [16]byte
	if len(salt) != opensslSaltLen {
		return key, iv, fmt.Errorf("invalid salt length %d", len(salt))
	}
	dk, err := pbkdf2.Key(sha256.New, string(secret), salt, pbkdf2IterCount, 48)
	if err != nil {
		return key, iv, fmt.Errorf("pbkdf2-hmac-sha256: %w", err)
	}
	copy(key[:], dk[:32])
	copy(iv[:], dk[32:48])
	clear(dk)
	return key, iv, nil
}

// chacha20State implements OpenSSL EVP_chacha20 / LibreSSL EVP_chacha20 stream state:
// iv[0:8] forms the 64-bit little-endian block counter (words 12..13) and iv[8:16] forms words 14..15.
// Legacy 8-byte DJB ChaCha (`chaChaVariantDJB8`) initializes ctr=0 and words 14..15 from iv[0:8].
type chacha20State struct {
	key   [8]uint32
	ctr   uint64
	nonce [2]uint32
	ks    [64]byte
	ksOff int
}

func newChaCha20State(key [32]byte, iv [16]byte) *chacha20State {
	s := &chacha20State{
		ctr: binary.LittleEndian.Uint64(iv[0:8]),
		nonce: [2]uint32{
			binary.LittleEndian.Uint32(iv[8:12]),
			binary.LittleEndian.Uint32(iv[12:16]),
		},
		ksOff: 64,
	}
	for i := 0; i < 8; i++ {
		s.key[i] = binary.LittleEndian.Uint32(key[i*4 : (i+1)*4])
	}
	return s
}

func newChaCha20DJB8State(key [32]byte, nonce8 [8]byte) *chacha20State {
	s := &chacha20State{
		ctr: 0,
		nonce: [2]uint32{
			binary.LittleEndian.Uint32(nonce8[0:4]),
			binary.LittleEndian.Uint32(nonce8[4:8]),
		},
		ksOff: 64,
	}
	for i := 0; i < 8; i++ {
		s.key[i] = binary.LittleEndian.Uint32(key[i*4 : (i+1)*4])
	}
	return s
}

func (s *chacha20State) wipe() {
	if s == nil {
		return
	}
	clear(s.key[:])
	clear(s.nonce[:])
	clear(s.ks[:])
	s.ctr = 0
	s.ksOff = 64
}

func (s *chacha20State) nextBlock(out *[64]byte) {
	const (
		c0 uint32 = 0x61707865
		c1 uint32 = 0x3320646e
		c2 uint32 = 0x79622d32
		c3 uint32 = 0x6b206574
	)

	j4, j5, j6, j7 := s.key[0], s.key[1], s.key[2], s.key[3]
	j8, j9, j10, j11 := s.key[4], s.key[5], s.key[6], s.key[7]
	j12 := uint32(s.ctr)
	j13 := uint32(s.ctr >> 32)
	j14, j15 := s.nonce[0], s.nonce[1]
	s.ctr++

	x0, x1, x2, x3 := c0, c1, c2, c3
	x4, x5, x6, x7 := j4, j5, j6, j7
	x8, x9, x10, x11 := j8, j9, j10, j11
	x12, x13, x14, x15 := j12, j13, j14, j15

	for i := 0; i < 10; i++ {
		// Column round
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 16)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 12)
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 8)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 7)

		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 16)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 12)
		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 8)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 7)

		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 16)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 12)
		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 8)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 7)

		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 16)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 12)
		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 8)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 7)

		// Diagonal round
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 16)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 12)
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 8)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 7)

		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 16)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 12)
		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 8)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 7)

		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 16)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 12)
		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 8)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 7)

		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 16)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 12)
		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 8)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 7)
	}

	binary.LittleEndian.PutUint32(out[0:4], x0+c0)
	binary.LittleEndian.PutUint32(out[4:8], x1+c1)
	binary.LittleEndian.PutUint32(out[8:12], x2+c2)
	binary.LittleEndian.PutUint32(out[12:16], x3+c3)
	binary.LittleEndian.PutUint32(out[16:20], x4+j4)
	binary.LittleEndian.PutUint32(out[20:24], x5+j5)
	binary.LittleEndian.PutUint32(out[24:28], x6+j6)
	binary.LittleEndian.PutUint32(out[28:32], x7+j7)
	binary.LittleEndian.PutUint32(out[32:36], x8+j8)
	binary.LittleEndian.PutUint32(out[36:40], x9+j9)
	binary.LittleEndian.PutUint32(out[40:44], x10+j10)
	binary.LittleEndian.PutUint32(out[44:48], x11+j11)
	binary.LittleEndian.PutUint32(out[48:52], x12+j12)
	binary.LittleEndian.PutUint32(out[52:56], x13+j13)
	binary.LittleEndian.PutUint32(out[56:60], x14+j14)
	binary.LittleEndian.PutUint32(out[60:64], x15+j15)
}

func (s *chacha20State) xorKeyStream(dst, src []byte) {
	i := 0
	if s.ksOff < 64 {
		for i < len(src) && s.ksOff < 64 {
			dst[i] = src[i] ^ s.ks[s.ksOff]
			i++
			s.ksOff++
		}
	}
	var blk [64]byte
	for len(src)-i >= 64 {
		s.nextBlock(&blk)
		for j := 0; j < 64; j++ {
			dst[i+j] = src[i+j] ^ blk[j]
		}
		i += 64
	}
	if i < len(src) {
		s.nextBlock(&s.ks)
		s.ksOff = 0
		for i < len(src) {
			dst[i] = src[i] ^ s.ks[s.ksOff]
			i++
			s.ksOff++
		}
	}
	clear(blk[:])
}

type chachaEncryptReader struct {
	ctx    context.Context
	plain  io.Reader
	state  *chacha20State
	hdr    [opensslHeaderLen]byte
	hdrOff int
	closed bool
	done   bool
}

func newChaChaEncryptReader(ctx context.Context, encSecret []byte, plain io.Reader) (io.ReadCloser, error) {
	return newChaChaEncryptReaderVariant(ctx, encSecret, plain, chaChaVariantEVP16)
}

func newChaChaEncryptReaderVariant(ctx context.Context, encSecret []byte, plain io.Reader, variant chaChaVariant) (io.ReadCloser, error) {
	var salt [opensslSaltLen]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return nil, fmt.Errorf("read CSPRNG salt: %w", err)
	}
	key, iv, err := deriveOpenSSLChaChaKeyIV(encSecret, salt[:])
	if err != nil {
		return nil, err
	}
	var st *chacha20State
	if variant == chaChaVariantDJB8 {
		var n8 [8]byte
		copy(n8[:], iv[0:8])
		st = newChaCha20DJB8State(key, n8)
		clear(n8[:])
	} else {
		st = newChaCha20State(key, iv)
	}
	clear(key[:])
	clear(iv[:])

	r := &chachaEncryptReader{
		ctx:   ctx,
		plain: plain,
		state: st,
	}
	copy(r.hdr[0:8], opensslSaltMagic)
	copy(r.hdr[8:16], salt[:])
	return r, nil
}

func (r *chachaEncryptReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if r.done {
		return 0, io.EOF
	}
	if err := r.ctx.Err(); err != nil {
		r.state.wipe()
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}

	written := 0
	if r.hdrOff < opensslHeaderLen {
		nHdr := copy(p, r.hdr[r.hdrOff:opensslHeaderLen])
		r.hdrOff += nHdr
		written += nHdr
		if written == len(p) {
			return written, nil
		}
	}

	n, err := r.plain.Read(p[written:])
	if n > 0 {
		sub := p[written : written+n]
		r.state.xorKeyStream(sub, sub)
		written += n
	}
	if err == io.EOF {
		r.done = true
		r.state.wipe()
		return written, io.EOF
	}
	if err != nil {
		r.state.wipe()
		return written, err
	}
	return written, nil
}

func (r *chachaEncryptReader) Close() error {
	r.closed = true
	r.state.wipe()
	return nil
}

type chachaDecryptReader struct {
	ctx          context.Context
	cipher       io.Reader
	secret       []byte
	variant      chaChaVariant
	state        *chacha20State
	preDec       [4]byte
	preOff       int
	preLen       int
	sawCipherEOF bool
	inited       bool
	closed       bool
	done         bool
}

func newChaChaDecryptReader(ctx context.Context, encSecret []byte, cipher io.Reader) (io.ReadCloser, error) {
	return newChaChaDecryptReaderVariant(ctx, encSecret, cipher, chaChaVariantAutoZstd)
}

func newChaChaDecryptReaderVariant(ctx context.Context, encSecret []byte, cipher io.Reader, variant chaChaVariant) (io.ReadCloser, error) {
	sec := make([]byte, len(encSecret))
	copy(sec, encSecret)
	return &chachaDecryptReader{
		ctx:     ctx,
		cipher:  cipher,
		secret:  sec,
		variant: variant,
	}, nil
}

func (r *chachaDecryptReader) initHeader() error {
	var hdr [opensslHeaderLen]byte
	if _, err := io.ReadFull(r.cipher, hdr[:]); err != nil {
		clear(r.secret)
		return fmt.Errorf("read OpenSSL ChaCha20 salt header: %w", err)
	}
	if string(hdr[:8]) != opensslSaltMagic {
		clear(r.secret)
		return errors.New("invalid OpenSSL stream header: missing Salted__ magic")
	}
	key, iv, err := deriveOpenSSLChaChaKeyIV(r.secret, hdr[8:16])
	clear(r.secret)
	if err != nil {
		return err
	}

	switch r.variant {
	case chaChaVariantDJB8:
		var n8 [8]byte
		copy(n8[:], iv[0:8])
		r.state = newChaCha20DJB8State(key, n8)
		clear(n8[:])

	case chaChaVariantEVP16:
		r.state = newChaCha20State(key, iv)

	default:
		var probe [4]byte
		nProbe, pErr := io.ReadFull(r.cipher, probe[:])
		if pErr != nil && pErr != io.EOF && pErr != io.ErrUnexpectedEOF {
			clear(key[:])
			clear(iv[:])
			clear(probe[:])
			return fmt.Errorf("read ChaCha20 stream prefix: %w", pErr)
		}
		if pErr == io.EOF || pErr == io.ErrUnexpectedEOF {
			r.sawCipherEOF = true
		}

		evpSt := newChaCha20State(key, iv)
		switch {
		case nProbe == 0:
			r.state = evpSt
		case nProbe < 4:
			evpSt.xorKeyStream(r.preDec[:nProbe], probe[:nProbe])
			r.preLen = nProbe
			r.state = evpSt
		default:
			var evpOut [4]byte
			evpSt.xorKeyStream(evpOut[:], probe[:4])
			if isZstdFrameMagic(evpOut[:]) {
				copy(r.preDec[:4], evpOut[:])
				r.preLen = 4
				r.state = evpSt
			} else {
				var n8 [8]byte
				copy(n8[:], iv[0:8])
				djbSt := newChaCha20DJB8State(key, n8)
				clear(n8[:])
				var djbOut [4]byte
				djbSt.xorKeyStream(djbOut[:], probe[:4])
				if isZstdFrameMagic(djbOut[:]) {
					evpSt.wipe()
					copy(r.preDec[:4], djbOut[:])
					r.preLen = 4
					r.state = djbSt
				} else {
					djbSt.wipe()
					copy(r.preDec[:4], evpOut[:])
					r.preLen = 4
					r.state = evpSt
				}
				clear(djbOut[:])
			}
			clear(evpOut[:])
		}
		clear(probe[:])
	}

	clear(key[:])
	clear(iv[:])
	r.inited = true
	return nil
}

func (r *chachaDecryptReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	if r.done {
		return 0, io.EOF
	}
	if err := r.ctx.Err(); err != nil {
		r.wipe()
		return 0, err
	}
	if !r.inited {
		if err := r.initHeader(); err != nil {
			return 0, err
		}
	}
	if len(p) == 0 {
		return 0, nil
	}

	written := 0
	if r.preOff < r.preLen {
		nPre := copy(p, r.preDec[r.preOff:r.preLen])
		r.preOff += nPre
		written += nPre
		if r.preOff >= r.preLen {
			clear(r.preDec[:])
		}
		if written == len(p) {
			if r.sawCipherEOF && r.preOff >= r.preLen {
				r.done = true
				r.wipe()
				return written, io.EOF
			}
			return written, nil
		}
	}
	if r.sawCipherEOF {
		r.done = true
		r.wipe()
		return written, io.EOF
	}

	n, err := r.cipher.Read(p[written:])
	if n > 0 {
		sub := p[written : written+n]
		r.state.xorKeyStream(sub, sub)
		written += n
	}
	if err == io.EOF {
		r.done = true
		r.wipe()
		return written, io.EOF
	}
	if err != nil {
		r.wipe()
		return written, err
	}
	return written, nil
}

func (r *chachaDecryptReader) wipe() {
	clear(r.secret)
	clear(r.preDec[:])
	if r.state != nil {
		r.state.wipe()
	}
}

func (r *chachaDecryptReader) Close() error {
	r.closed = true
	r.wipe()
	return nil
}
