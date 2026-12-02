package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Core: RFC 4226 (HOTP) / RFC 6238 (TOTP) — stdlib only
// ---------------------------------------------------------------------------

func hashFor(algo string) func() hash.Hash {
	switch strings.ToUpper(strings.TrimSpace(algo)) {
	case "SHA256", "SHA-256":
		return sha256.New
	case "SHA512", "SHA-512":
		return sha512.New
	default:
		return sha1.New
	}
}

func normAlgo(algo string) string {
	switch strings.ToUpper(strings.TrimSpace(algo)) {
	case "SHA256", "SHA-256":
		return "SHA256"
	case "SHA512", "SHA-512":
		return "SHA512"
	default:
		return "SHA1"
	}
}

// decodeSecret accepts a base32 secret (spaces/lowercase/padding tolerated).
func decodeSecret(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	s = strings.TrimRight(s, "=")
	if s == "" {
		return nil, fmt.Errorf("empty secret")
	}
	if m := len(s) % 8; m != 0 {
		s += strings.Repeat("=", 8-m)
	}
	return base32.StdEncoding.DecodeString(s)
}

// hotp implements RFC 4226 dynamic truncation.
func hotp(key []byte, counter uint64, digits int, algo string) string {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint64(buf, counter)
	mac := hmac.New(hashFor(algo), key)
	mac.Write(buf)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	code = code % mod
	return fmt.Sprintf("%0*d", digits, code)
}

func totpAt(key []byte, t time.Time, period, digits int, algo string) string {
	counter := uint64(t.Unix()) / uint64(period)
	return hotp(key, counter, digits, algo)
}

// validateTOTP returns whether code matches within +/- window steps, and the matching step.
func validateTOTP(key []byte, code string, now time.Time, period, digits int, algo string, window int) (bool, int) {
	for s := -window; s <= window; s++ {
		cand := totpAt(key, now.Add(time.Duration(s*period)*time.Second), period, digits, algo)
		if hmac.Equal([]byte(cand), []byte(code)) {
			return true, s
		}
	}
	return false, 0
}

func provisioningURI(issuer, account, b32, algo string, digits, period int) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", b32)
	q.Set("issuer", issuer)
	q.Set("algorithm", normAlgo(algo))
	q.Set("digits", strconv.Itoa(digits))
	q.Set("period", strconv.Itoa(period))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// parseOtpauth returns ordered fields, a live code (if a totp secret decodes), or error.
func parseOtpauth(raw string) ([][2]string, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "otpauth" {
		return nil, "", fmt.Errorf("not a valid otpauth:// URI")
	}
	q := u.Query()
	label := strings.TrimPrefix(u.Path, "/")
	algo := firstNonEmpty(q.Get("algorithm"), "SHA1")
	digS := firstNonEmpty(q.Get("digits"), "6")
	perS := firstNonEmpty(q.Get("period"), "30")
	fields := [][2]string{
		{"type", u.Host},
		{"label", label},
		{"secret", q.Get("secret")},
		{"issuer", q.Get("issuer")},
		{"algorithm", algo},
		{"digits", digS},
		{"period", perS},
	}
	if u.Host == "hotp" {
		fields = append(fields, [2]string{"counter", firstNonEmpty(q.Get("counter"), "0")})
	}
	live := ""
	if u.Host == "totp" && q.Get("secret") != "" {
		if key, err := decodeSecret(q.Get("secret")); err == nil {
			d, _ := strconv.Atoi(digS)
			p, _ := strconv.Atoi(perS)
			if d == 0 {
				d = 6
			}
			if p == 0 {
				p = 30
			}
			live = totpAt(key, time.Now(), p, d, algo)
		}
	}
	return fields, live, nil
}
