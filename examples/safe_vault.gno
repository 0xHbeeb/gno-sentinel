package vault

import (
	"strconv"
	"strings"

	"chain/runtime"
)

var (
	balances   = make(map[string]int64)
	totalVault int64
	adminAddr  string
)

// Init sets the admin address dynamically during realm deployment.
func Init(cur realm) {
	adminAddr = string(cur.Previous().Address())
}

// Deposit uses `cur realm` and authenticates via `cur.Previous().Address()`.
func Deposit(cur realm, amount int64) {
	if amount <= 0 {
		return
	}
	caller := string(cur.Previous().Address())
	balances[caller] += amount
	totalVault += amount
}

// Withdraw follows Checks-Effects-Interactions: state is updated before SendCoins.
func Withdraw(cur realm, amount int64) {
	callerAddr := cur.Previous().Address()
	caller := string(callerAddr)
	if amount <= 0 || balances[caller] < amount {
		return
	}

	// Effects first
	balances[caller] -= amount
	totalVault -= amount

	// Interaction last
	banker := runtime.GetBanker()
	banker.SendCoins(callerAddr, amount)
}

// Render avoids panic() and avoids fmt.Sprintf inside loops.
func Render(path string) string {
	if path == "status" {
		return "admin=" + adminAddr + ", total=" + strconv.FormatInt(totalVault, 10)
	}

	var b strings.Builder
	for k, v := range balances {
		b.WriteString("- ")
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(strconv.FormatInt(v, 10))
		b.WriteByte('\n')
	}
	return b.String()
}
