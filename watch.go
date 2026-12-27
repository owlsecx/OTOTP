package main

import (
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"
)

// ============================================================
// Live watch & multi-account  (v2.0)
// ============================================================

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return string(r[:n])
	}
	return string(r[:n-1]) + "…"
}

type acct struct {
	label  string
	key    []byte
	algo   string
	digits int
	period int
	err    string
}

// parseAcctLine understands an otpauth:// URI, a "label:BASE32SECRET" line, or a
// bare base32 secret. Blank lines and '#' comments return ok=false.
func parseAcctLine(line string) (acct, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return acct{}, false
	}
	if strings.HasPrefix(line, "otpauth://") {
		u, err := url.Parse(line)
		if err != nil || u.Host != "totp" {
			return acct{label: trunc(line, 28), err: "not a totp otpauth URI"}, true
		}
		q := u.Query()
		label := strings.TrimPrefix(u.Path, "/")
		label = firstNonEmpty(label, q.Get("issuer"))
		algo := normAlgo(firstNonEmpty(q.Get("algorithm"), "SHA1"))
		d, _ := strconv.Atoi(firstNonEmpty(q.Get("digits"), "6"))
		p, _ := strconv.Atoi(firstNonEmpty(q.Get("period"), "30"))
		if d <= 0 {
			d = 6
		}
		if p <= 0 {
			p = 30
		}
		key, err := decodeSecret(q.Get("secret"))
		if err != nil {
			return acct{label: firstNonEmpty(label, "account"), err: "bad secret"}, true
		}
		return acct{label: firstNonEmpty(label, "account"), key: key, algo: algo, digits: d, period: p}, true
	}
	if i := strings.LastIndex(line, ":"); i > 0 {
		label := strings.TrimSpace(line[:i])
		key, err := decodeSecret(strings.TrimSpace(line[i+1:]))
		if err != nil {
			return acct{label: label, err: "bad secret"}, true
		}
		return acct{label: label, key: key, algo: "SHA1", digits: 6, period: 30}, true
	}
	key, err := decodeSecret(line)
	if err != nil {
		return acct{label: trunc(line, 20), err: "unrecognised line"}, true
	}
	return acct{label: "account", key: key, algo: "SHA1", digits: 6, period: 30}, true
}

// watchLoop redraws via render() once a second until the user presses Ctrl-C.
func watchLoop(render func()) int {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	render()
	for {
		select {
		case <-sig:
			fmt.Println()
			okMsg("stopped")
			return 0
		case <-ticker.C:
			render()
		}
	}
}

func cliWatch(secret, algo string, digits, period int) int {
	key, err := decodeSecret(secret)
	if err != nil {
		errMsg("bad base32 secret: " + err.Error())
		return 2
	}
	algo = normAlgo(algo)
	if period <= 0 {
		period = 30
	}
	render := func() {
		clear()
		banner()
		header("TOTP — live")
		now := time.Now()
		code := totpAt(key, now, period, digits, algo)
		rem := period - int(now.Unix()%int64(period))
		barw := 30
		filled := barw * rem / period
		if filled < 0 {
			filled = 0
		}
		bar := strings.Repeat("█", filled) + strings.Repeat("░", barw-filled)
		info(fmt.Sprintf("Algorithm %s · Digits %d · Period %ds", algo, digits, period))
		fmt.Println()
		fmt.Println("   " + col("▸ CODE  ", CY) + col(code, GRN+B))
		fmt.Println("   " + col(bar, CY) + col(fmt.Sprintf("  %2ds left", rem), DIM))
		fmt.Println()
		fmt.Println(col("   Ctrl-C to stop", DIM))
	}
	return watchLoop(render)
}

func cliAccounts(path string, watch bool) int {
	data, err := os.ReadFile(path)
	if err != nil {
		errMsg(err.Error())
		return 1
	}
	var accts []acct
	for _, ln := range strings.Split(string(data), "\n") {
		if a, ok := parseAcctLine(ln); ok {
			accts = append(accts, a)
		}
	}
	if len(accts) == 0 {
		errMsg("no accounts found in " + path)
		return 1
	}
	render := func() {
		if watch {
			clear()
		}
		banner()
		header(fmt.Sprintf("Accounts — %d", len(accts)))
		now := time.Now()
		rows := [][]string{}
		for _, a := range accts {
			if a.err != "" {
				rows = append(rows, []string{trunc(a.label, 28), col("—", GY), col(a.err, R)})
				continue
			}
			code := totpAt(a.key, now, a.period, a.digits, a.algo)
			rem := a.period - int(now.Unix()%int64(a.period))
			rows = append(rows, []string{trunc(a.label, 28), col(code, GRN+B), fmt.Sprintf("%ds", rem)})
		}
		table([]string{"Account", "Code", "Valid"}, rows)
		if watch {
			fmt.Println()
			fmt.Println(col("   Ctrl-C to stop", DIM))
		}
	}
	if !watch {
		render()
		return 0
	}
	return watchLoop(render)
}

func doWatch() {
	header("Live TOTP")
	secret := askStr("Base32 secret", "")
	if strings.TrimSpace(secret) == "" {
		warnMsg("no secret entered")
		return
	}
	algo := askStr("Algorithm (SHA1/SHA256/SHA512)", "SHA1")
	digits := askInt("Digits", 6)
	period := askInt("Period (seconds)", 30)
	cliWatch(secret, algo, digits, period)
}

func doAccounts() {
	header("Accounts File")
	info("A text file: one otpauth:// URI, 'label:BASE32', or bare secret per line.")
	path := askStr("Path to accounts file", "")
	if strings.TrimSpace(path) == "" {
		warnMsg("no path entered")
		return
	}
	live := strings.ToLower(askStr("Live refresh? (y/n)", "y"))
	cliAccounts(path, live == "y" || live == "yes")
}
