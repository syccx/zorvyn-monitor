package collector

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"net/http"
	"time"
)

// FetchFaviconHash fetches /favicon.ico and computes the Shodan/FOFA/httpx-compatible MMH3 hash.
func (c *Collector) FetchFaviconHash(ctx context.Context, scheme, host string) string {
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, scheme+"://"+host+"/favicon.ico", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Zorvyn-Monitor/4.3")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil || len(data) == 0 {
		return ""
	}
	return mmh3Favicon(data)
}

// stdBase64 mirrors httpx/common/hashes/hashes.go (76-char RFC2045 line wrap + trailing newline).
func stdBase64(braw []byte) []byte {
	bckd := base64.StdEncoding.EncodeToString(braw)
	var buffer bytes.Buffer
	for i := 0; i < len(bckd); i++ {
		buffer.WriteByte(bckd[i])
		if (i+1)%76 == 0 {
			buffer.WriteByte('\n')
		}
	}
	if len(bckd)%76 != 0 || len(bckd) == 0 {
		buffer.WriteByte('\n')
	}
	return buffer.Bytes()
}

func mmh3Favicon(data []byte) string {
	return fmt.Sprintf("%d", int32(murmur3Sum32(stdBase64(data), 0)))
}

// Pure-Go MurmurHash3 32-bit (zero external dependencies).
func murmur3Sum32(data []byte, seed uint32) uint32 {
	const (
		c1 = 0xcc9e2d51
		c2 = 0x1b873593
	)
	h1 := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k1 := binary.LittleEndian.Uint32(data[i*4:])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
		h1 = bits.RotateLeft32(h1, 13)
		h1 = h1*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
	}
	h1 ^= uint32(len(data))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16
	return h1
}
