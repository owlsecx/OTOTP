package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help (TUI) — shares the house help layout
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	out := []string{}
	cur := ""
	for _, w := range words {
		if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
			out = append(out, cur)
			cur = w
		} else if cur == "" {
			cur = w
		} else {
			cur += " " + w
		}
	}
	out = append(out, cur)
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func tuiHelp() {
	clear()
	banner()
	rule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	rule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	rule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	usage()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OTOTP generates and checks the one-time codes used for two-factor authentication. It implements TOTP (RFC 6238, time-based) and HOTP (RFC 4226, counter-based) from scratch on the Go standard library (crypto/hmac + SHA-1/256/512).",
	"Use it to generate a live 2FA code from a shared secret, validate a code with a drift window, mint a brand-new secret with an otpauth:// provisioning URI for an authenticator app, or decode and inspect an existing otpauth URI.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Each option asks for its inputs; press Enter to accept the default shown in brackets. [H] opens this help, [0] or q quits.",
	"Secrets are entered in base32 (spaces, lowercase and padding are tolerated). Everything also works from the command line (see page 2) for scripting.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Generate TOTP code: enter a base32 secret, digits, period and algorithm; prints the current code, seconds remaining, and the previous/next window codes."},
	{"2", "Generate HOTP codes: enter a secret and a starting counter; prints a table of five consecutive counter-based codes."},
	{"3", "Validate a TOTP code: paste a secret and a code; OTOTP checks it against the current, previous and next windows (± your chosen step count) and reports the drift."},
	{"4", "New secret + otpauth URI: generates a random base32 secret and a ready-to-scan otpauth:// URI, and proves it by printing the current code."},
	{"5", "Inspect otpauth:// URI: decodes the type, label, secret, issuer, algorithm, digits and period, and prints a live code when it is a totp URI."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Most services use the defaults: SHA1, 6 digits, 30-second period. Change them only if the provider says so."},
	{"*", "When validating, a window of 1 tolerates one 30-second step of clock drift each way. Keep it small (1–2) to limit the attack surface."},
	{"*", "--quiet prints only the code, handy in scripts: CODE=$(OTOTP --totp --secret \"$S\" --quiet)."},
	{"*", "Run --selftest to check OTOTP against the published RFC 4226 and RFC 6238 test vectors."},
}
