// ============================================================
//
//	OTOTP — TOTP / HOTP 2FA Code Generator & Validator
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only, CGO disabled, static build) — OWL suite
//
//	TOTP (RFC 6238) and HOTP (RFC 4226) implemented from scratch on
//	crypto/hmac and the SHA-1/SHA-256/SHA-512 families. Generate live
//	codes, validate with a drift window, mint new secrets with an
//	otpauth:// provisioning URI, and inspect existing otpauth URIs.
//
// ============================================================
package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

func usage() {
	banner()
	sec := func(t string) { fmt.Println("  " + col(t, CY+B)) }
	sec("USAGE")
	fmt.Println("    " + APPNAME + " [flags]            (no flags → interactive TUI)")
	fmt.Println()
	sec("MODES")
	fmt.Println("    --totp             print the current TOTP code (needs --secret)")
	fmt.Println("    --hotp             print a HOTP code (needs --secret, --counter)")
	fmt.Println("    --validate CODE    check CODE against --secret within --window steps")
	fmt.Println("    --gen              mint a random secret + otpauth URI")
	fmt.Println("    --parse URI        decode an otpauth:// URI (and print a live code)")
	fmt.Println()
	sec("PARAMETERS")
	fmt.Println("    --secret STR       base32 shared secret")
	fmt.Println("    --algo NAME        SHA1 (default) | SHA256 | SHA512")
	fmt.Println("    --digits N         code length (default 6)")
	fmt.Println("    --period N         TOTP step seconds (default 30)")
	fmt.Println("    --counter N        HOTP counter (default 0)")
	fmt.Println("    --window N         validation drift, ± steps (default 1)")
	fmt.Println("    --issuer STR       issuer label for --gen (default OWL)")
	fmt.Println("    --account STR      account name for --gen")
	fmt.Println("    --bytes N          secret size for --gen (default 20)")
	fmt.Println()
	sec("OUTPUT")
	fmt.Println("    --quiet            print only the code / result — scriptable")
	fmt.Println("    --no-color         disable ANSI colour")
	fmt.Println()
	sec("GENERAL")
	fmt.Println("    --demo  --selftest  --version  -h/--help")
	fmt.Println()
	sec("EXAMPLES")
	fmt.Println("    " + APPNAME + " --totp --secret JBSWY3DPEHPK3PXP")
	fmt.Println("    " + APPNAME + " --totp --secret JBSWY3DPEHPK3PXP --quiet")
	fmt.Println("    " + APPNAME + " --hotp --secret JBSWY3DPEHPK3PXP --counter 5")
	fmt.Println("    " + APPNAME + " --validate 123456 --secret JBSWY3DPEHPK3PXP --window 2")
	fmt.Println("    " + APPNAME + " --gen --issuer ACME --account alice@acme.io")
	fmt.Println("    " + APPNAME + " --parse 'otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP&issuer=ACME'")
	fmt.Println()
	rule()
}

// ---------------------------------------------------------------------------
// Demo + self-test
// ---------------------------------------------------------------------------

func runDemo() {
	banner()
	header("Demo — RFC test-vector secret")
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // base32 of "12345678901234567890"
	key, _ := decodeSecret(secret)
	info("base32 secret : " + secret)
	info("decoded (ASCII): 12345678901234567890")
	fmt.Println()
	rows := [][]string{}
	for _, c := range []uint64{0, 1, 2, 3, 4} {
		rows = append(rows, []string{strconv.FormatUint(c, 10), hotp(key, c, 6, "SHA1")})
	}
	fmt.Println("  " + col("HOTP (SHA1, 6 digits):", B+CY))
	table([]string{"Counter", "Code"}, rows)
	fmt.Println()
	t := time.Unix(59, 0)
	fmt.Println("  " + col("TOTP at Unix t=59 (RFC 6238):", B+CY))
	table([]string{"Algorithm", "8-digit code"}, [][]string{
		{"SHA1", totpAt(key, t, 30, 8, "SHA1")},
	})
}

// ---------------------------------------------------------------------------

func main() {
	var (
		fTOTP  = flag.Bool("totp", false, "")
		fWatch = flag.Bool("watch", false, "")
		fAccts = flag.String("accounts", "", "")
		fHOTP  = flag.Bool("hotp", false, "")
		fVal   = flag.String("validate", "", "")
		fGen   = flag.Bool("gen", false, "")
		fParse = flag.String("parse", "", "")

		fSecret = flag.String("secret", "", "")
		fAlgo   = flag.String("algo", "SHA1", "")
		fDigits = flag.Int("digits", 6, "")
		fPeriod = flag.Int("period", 30, "")
		fCount  = flag.Int("counter", 0, "")
		fWindow = flag.Int("window", 1, "")
		fIssuer = flag.String("issuer", "OWL", "")
		fAcct   = flag.String("account", "user@owlsec.org", "")
		fBytes  = flag.Int("bytes", 20, "")

		fQuiet = flag.Bool("quiet", false, "")
		fNoCol = flag.Bool("no-color", false, "")
		fDemo  = flag.Bool("demo", false, "")
		fSelf  = flag.Bool("selftest", false, "")
		fVerN  = flag.Bool("version", false, "")
	)
	flag.Usage = usage
	flag.Parse()
	if *fNoCol {
		noColor = true
	}
	switch {
	case *fVerN:
		fmt.Printf("%s %s  (OWL suite — %s / %s)\n", APPNAME, VERSION, AUTHOR, WEBSITE)
		return
	case *fSelf:
		os.Exit(runSelfTest())
	case *fDemo:
		runDemo()
		return
	case *fAccts != "":
		os.Exit(cliAccounts(*fAccts, *fWatch))
	case *fWatch:
		os.Exit(cliWatch(*fSecret, *fAlgo, *fDigits, *fPeriod))
	case *fTOTP:
		os.Exit(cliTOTP(*fSecret, *fAlgo, *fDigits, *fPeriod, *fQuiet))
	case *fHOTP:
		os.Exit(cliHOTP(*fSecret, *fAlgo, *fDigits, uint64(*fCount), *fQuiet))
	case *fVal != "":
		os.Exit(cliValidate(*fVal, *fSecret, *fAlgo, *fDigits, *fPeriod, *fWindow, *fQuiet))
	case *fGen:
		os.Exit(cliGen(*fIssuer, *fAcct, *fBytes, *fQuiet))
	case *fParse != "":
		os.Exit(cliParse(*fParse, *fQuiet))
	default:
		interactive()
	}
}
