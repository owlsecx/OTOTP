package main

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// Interactive handlers
// ---------------------------------------------------------------------------

func askInt(label string, def int) int {
	v := prompt(label + " [" + strconv.Itoa(def) + "]")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func askStr(label, def string) string {
	v := prompt(label + " [" + def + "]")
	if v == "" {
		return def
	}
	return v
}

func doTOTPNow() {
	sec := prompt("base32 secret")
	key, err := decodeSecret(sec)
	if err != nil {
		errMsg("bad base32 secret: " + err.Error())
		pause()
		return
	}
	digits := askInt("digits", 6)
	period := askInt("period seconds", 30)
	algo := normAlgo(askStr("algorithm (SHA1/SHA256/SHA512)", "SHA1"))
	clear()
	banner()
	header("TOTP — current code")
	now := time.Now()
	code := totpAt(key, now, period, digits, algo)
	rem := period - int(now.Unix()%int64(period))
	info(fmt.Sprintf("Key bytes : %d", len(key)))
	info(fmt.Sprintf("Algorithm : %s   Digits: %d   Period: %ds", algo, digits, period))
	fmt.Println()
	fmt.Println("   " + col("▸ CODE  ", CY) + col(code, GRN+B))
	fmt.Println()
	if rem <= 5 {
		warnMsg(fmt.Sprintf("Valid for %d more second(s) — expiring soon", rem))
	} else {
		info(fmt.Sprintf("Valid for %d more second(s)", rem))
	}
	prev := totpAt(key, now.Add(-time.Duration(period)*time.Second), period, digits, algo)
	next := totpAt(key, now.Add(time.Duration(period)*time.Second), period, digits, algo)
	fmt.Println()
	table([]string{"Window", "Code"}, [][]string{
		{"-1 (prev)", prev},
		{" 0 (now) ", col(code, GRN+B)},
		{"+1 (next)", next},
	})
	pause()
}

func doHOTP() {
	sec := prompt("base32 secret")
	key, err := decodeSecret(sec)
	if err != nil {
		errMsg("bad base32 secret: " + err.Error())
		pause()
		return
	}
	counter := askInt("counter value", 0)
	digits := askInt("digits", 6)
	algo := normAlgo(askStr("algorithm (SHA1/SHA256/SHA512)", "SHA1"))
	clear()
	banner()
	header(fmt.Sprintf("HOTP — counters %d..%d", counter, counter+4))
	rows := [][]string{}
	for i := 0; i < 5; i++ {
		c := uint64(counter + i)
		rows = append(rows, []string{strconv.FormatUint(c, 10), hotp(key, c, digits, algo)})
	}
	table([]string{"Counter", "Code"}, rows)
	pause()
}

func doValidate() {
	sec := prompt("base32 secret")
	key, err := decodeSecret(sec)
	if err != nil {
		errMsg("bad base32 secret: " + err.Error())
		pause()
		return
	}
	code := strings.TrimSpace(prompt("code to validate"))
	digits := len(code)
	if digits < 6 || digits > 8 {
		digits = askInt("digits", 6)
	}
	period := askInt("period seconds", 30)
	algo := normAlgo(askStr("algorithm (SHA1/SHA256/SHA512)", "SHA1"))
	window := askInt("allowed +/- steps", 1)
	clear()
	banner()
	header("TOTP — validation")
	ok, step := validateTOTP(key, code, time.Now(), period, digits, algo, window)
	if ok {
		okMsg(fmt.Sprintf("VALID — matched at step offset %+d (%+d sec drift)", step, step*period))
	} else {
		errMsg("INVALID — no match within ±" + strconv.Itoa(window) + " step(s)")
	}
	pause()
}

func doGenSecret() {
	n := askInt("secret length in bytes (10=80bit,20=160bit)", 20)
	if n < 10 {
		n = 10
	}
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	b32 := strings.TrimRight(base32.StdEncoding.EncodeToString(raw), "=")
	issuer := askStr("issuer label", "OWL")
	account := askStr("account name", "user@owlsec.org")
	clear()
	banner()
	header("New shared secret")
	info(fmt.Sprintf("Generated %d random bytes (%d-bit)", n, n*8))
	fmt.Println()
	fmt.Println("   " + col("secret : ", CY) + col(b32, GRN+B))
	uri := provisioningURI(issuer, account, b32, "SHA1", 6, 30)
	fmt.Println()
	info("Provisioning URI (paste into your authenticator):")
	fmt.Println("   " + col(uri, W))
	key, _ := decodeSecret(b32)
	fmt.Println()
	info("Current TOTP for this secret: " + col(totpAt(key, time.Now(), 30, 6, "SHA1"), GRN+B))
	pause()
}

func doParseURI() {
	raw := prompt("otpauth:// URI")
	fields, live, err := parseOtpauth(raw)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	clear()
	banner()
	header("otpauth:// inspector")
	rows := [][]string{}
	for _, f := range fields {
		rows = append(rows, []string{f[0], f[1]})
	}
	table([]string{"Field", "Value"}, rows)
	if live != "" {
		fmt.Println()
		okMsg("Live code (now): " + col(live, GRN+B))
	}
	pause()
}

func cliTOTP(secret, algo string, digits, period int, quiet bool) int {
	key, err := decodeSecret(secret)
	if err != nil {
		errMsg("bad base32 secret: " + err.Error())
		return 2
	}
	code := totpAt(key, time.Now(), period, digits, normAlgo(algo))
	if quiet {
		fmt.Println(code)
		return 0
	}
	banner()
	header("TOTP — current code")
	now := time.Now()
	rem := period - int(now.Unix()%int64(period))
	info(fmt.Sprintf("Algorithm : %s   Digits: %d   Period: %ds", normAlgo(algo), digits, period))
	fmt.Println()
	fmt.Println("   " + col("▸ CODE  ", CY) + col(code, GRN+B) + col(fmt.Sprintf("   (valid %ds)", rem), DIM))
	return 0
}

func cliHOTP(secret, algo string, digits int, counter uint64, quiet bool) int {
	key, err := decodeSecret(secret)
	if err != nil {
		errMsg("bad base32 secret: " + err.Error())
		return 2
	}
	code := hotp(key, counter, digits, normAlgo(algo))
	if quiet {
		fmt.Println(code)
		return 0
	}
	banner()
	header("HOTP code")
	info(fmt.Sprintf("Algorithm : %s   Digits: %d   Counter: %d", normAlgo(algo), digits, counter))
	fmt.Println()
	fmt.Println("   " + col("▸ CODE  ", CY) + col(code, GRN+B))
	return 0
}

func cliValidate(code, secret, algo string, digits, period, window int, quiet bool) int {
	key, err := decodeSecret(secret)
	if err != nil {
		errMsg("bad base32 secret: " + err.Error())
		return 2
	}
	if digits == 0 {
		digits = len(code)
	}
	ok, step := validateTOTP(key, code, time.Now(), period, digits, normAlgo(algo), window)
	if ok {
		if !quiet {
			okMsg(fmt.Sprintf("VALID — step offset %+d", step))
		} else {
			fmt.Println("VALID")
		}
		return 0
	}
	if !quiet {
		errMsg("INVALID — no match within ±" + strconv.Itoa(window) + " step(s)")
	} else {
		fmt.Println("INVALID")
	}
	return 1
}

func cliGen(issuer, account string, nbytes int, quiet bool) int {
	if nbytes < 10 {
		nbytes = 10
	}
	raw := make([]byte, nbytes)
	if _, err := rand.Read(raw); err != nil {
		errMsg(err.Error())
		return 2
	}
	b32 := strings.TrimRight(base32.StdEncoding.EncodeToString(raw), "=")
	uri := provisioningURI(issuer, account, b32, "SHA1", 6, 30)
	if quiet {
		fmt.Println(b32)
		return 0
	}
	banner()
	header("New shared secret")
	fmt.Println("   " + col("secret : ", CY) + col(b32, GRN+B))
	fmt.Println("   " + col("uri    : ", CY) + col(uri, W))
	return 0
}

func cliParse(raw string, quiet bool) int {
	fields, live, err := parseOtpauth(raw)
	if err != nil {
		errMsg(err.Error())
		return 2
	}
	if quiet {
		if live != "" {
			fmt.Println(live)
		}
		return 0
	}
	banner()
	header("otpauth:// inspector")
	rows := [][]string{}
	for _, f := range fields {
		rows = append(rows, []string{f[0], f[1]})
	}
	table([]string{"Field", "Value"}, rows)
	if live != "" {
		fmt.Println()
		okMsg("Live code (now): " + col(live, GRN+B))
	}
	return 0
}
