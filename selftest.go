package main

import (
	"fmt"
	"time"
)

func runSelfTest() int {
	banner()
	header("Self-Test — RFC 4226 / RFC 6238 known-answer vectors")
	pass, fail := 0, 0
	check := func(name, got, want string) {
		if got == want {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W))
			fmt.Println("        got  " + col(got, GY))
			fmt.Println("        want " + col(want, GY))
		}
	}

	// RFC 4226 Appendix D — HOTP, secret ASCII "12345678901234567890", SHA1, 6 digits.
	hkey := []byte("12345678901234567890")
	hotpWant := []string{"755224", "287082", "359152", "969429", "338314",
		"254676", "287922", "162583", "399871", "520489"}
	for i, w := range hotpWant {
		check(fmt.Sprintf("HOTP RFC4226 count=%d", i), hotp(hkey, uint64(i), 6, "SHA1"), w)
	}

	// RFC 6238 Appendix B — TOTP, 8 digits, period 30, three seed lengths.
	sha1Key := []byte("12345678901234567890")
	sha256Key := []byte("12345678901234567890123456789012")
	sha512Key := []byte("1234567890123456789012345678901234567890123456789012345678901234")
	type tv struct {
		t                    int64
		sha1, sha256, sha512 string
	}
	vectors := []tv{
		{59, "94287082", "46119246", "90693936"},
		{1111111109, "07081804", "68084774", "25091201"},
		{1111111111, "14050471", "67062674", "99943326"},
		{1234567890, "89005924", "91819424", "93441116"},
		{2000000000, "69279037", "90698825", "38618901"},
		{20000000000, "65353130", "77737706", "47863826"},
	}
	for _, v := range vectors {
		tm := time.Unix(v.t, 0)
		check(fmt.Sprintf("TOTP RFC6238 SHA1   t=%d", v.t), totpAt(sha1Key, tm, 30, 8, "SHA1"), v.sha1)
		check(fmt.Sprintf("TOTP RFC6238 SHA256 t=%d", v.t), totpAt(sha256Key, tm, 30, 8, "SHA256"), v.sha256)
		check(fmt.Sprintf("TOTP RFC6238 SHA512 t=%d", v.t), totpAt(sha512Key, tm, 30, 8, "SHA512"), v.sha512)
	}

	// base32 decode tolerance (spaces / lowercase / missing padding).
	if k, err := decodeSecret("jbsw y3dp ehpk 3pxp"); err == nil && len(k) == 10 {
		pass++
		fmt.Println("  " + col("[✔] ", GRN) + col("base32 decode tolerates spaces/lowercase/padding", W))
	} else {
		fail++
		fmt.Println("  " + col("[✘] ", R) + col("base32 decode tolerance", W))
	}

	// validateTOTP accepts the correct current code and rejects a wrong one.
	nowCode := totpAt(sha1Key, time.Now(), 30, 6, "SHA1")
	if ok, _ := validateTOTP(sha1Key, nowCode, time.Now(), 30, 6, "SHA1", 1); ok {
		pass++
		fmt.Println("  " + col("[✔] ", GRN) + col("validateTOTP accepts the current code", W))
	} else {
		fail++
		fmt.Println("  " + col("[✘] ", R) + col("validateTOTP accepts the current code", W))
	}
	if ok, _ := validateTOTP(sha1Key, "000000", time.Now(), 30, 6, "SHA1", 1); !ok {
		pass++
		fmt.Println("  " + col("[✔] ", GRN) + col("validateTOTP rejects a wrong code", W))
	} else {
		fail++
		fmt.Println("  " + col("[✘] ", R) + col("validateTOTP rejects a wrong code", W))
	}

	// otpauth round-trip: build a URI, parse it back, confirm the secret survives.
	uri := provisioningURI("ACME", "alice@acme.io", "JBSWY3DPEHPK3PXP", "SHA1", 6, 30)
	if fields, _, err := parseOtpauth(uri); err == nil {
		got := ""
		for _, f := range fields {
			if f[0] == "secret" {
				got = f[1]
			}
		}
		if got == "JBSWY3DPEHPK3PXP" {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col("otpauth URI build→parse round-trip", W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col("otpauth URI round-trip (secret mismatch)", W))
		}
	} else {
		fail++
		fmt.Println("  " + col("[✘] ", R) + col("otpauth URI round-trip (parse failed)", W))
	}

	fmt.Println()
	rule()
	if fail == 0 {
		okMsg(fmt.Sprintf("ALL %d CHECKS PASSED", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}
