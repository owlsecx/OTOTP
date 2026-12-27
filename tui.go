package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Interactive menu
// ---------------------------------------------------------------------------

func menu(title string, items [][2]string) string {
	clear()
	banner()
	fmt.Println("  " + col("⬡  "+title, B+CY))
	fmt.Println()
	for i, it := range items {
		fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
			col(pad(it[0], 30), W) + col("─ "+it[1], DIM))
	}
	fmt.Println()
	fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 30), W) + col("─ How to use, every option, CLI flags & examples", DIM))
	fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 30), W) + col("─ Quit "+APPNAME, DIM))
	fmt.Println()
	rule()
	return prompt("Select option")
}

func interactive() {
	for {
		c := menu("Main Menu", [][2]string{
			{"Generate TOTP code (now)", "RFC 6238 time-based, live code"},
			{"Generate HOTP codes", "RFC 4226 counter-based table"},
			{"Validate a TOTP code", "with a ± drift window"},
			{"New secret + otpauth URI", "random base32 + QR-ready URI"},
			{"Inspect otpauth:// URI", "decode fields + live code"},
			{"Live TOTP (watch)", "code + countdown, refreshes each second"},
			{"Accounts file", "all current codes, authenticator-style"},
		})
		switch strings.ToLower(c) {
		case "1":
			doTOTPNow()
		case "2":
			doHOTP()
		case "3":
			doValidate()
		case "4":
			doGenSecret()
		case "5":
			doParseURI()
		case "6":
			doWatch()
		case "7":
			doAccounts()
		case "h", "help", "?":
			tuiHelp()
		case "0", "00", "q", "exit", "":
			clear()
			okMsg("Goodbye — owlsec.org")
			return
		default:
			warnMsg("unknown selection")
			pause()
		}
	}
}
