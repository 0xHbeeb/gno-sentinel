package vault

import (
	"fmt"
	"std"
)

var (
	balances   = make(map[string]int64)
	totalVault int64
	adminAddr  = "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5" // GNO-006: hardcoded bech32 address
)

// Deposit demonstrates GNO-001 (OriginCaller), GNO-002 (std.OriginCaller / legacy std),
// and GNO-003 (exported state-mutating function missing cur realm).
func Deposit(amount int64) {
	caller := std.OriginCaller()
	std.AssertOriginCall()
	key := string(caller)
	balances[key] += amount
	totalVault += amount
}

// Withdraw demonstrates GNO-005 (CEI violation: SendCoins before state mutation)
// and GNO-003 (missing cur realm).
func Withdraw(amount int64) {
	caller := std.PreviousRealm().Address()
	key := string(caller)
	if balances[key] < amount {
		return
	}

	banker.SendCoins(caller, amount)
	balances[key] -= amount
	totalVault -= amount
}

// Render demonstrates GNO-004 (panic inside Render) and GNO-006 (fmt.Sprintf inside loop in Render).
func Render(path string) string {
	if path == "panic" {
		panic("unexpected render failure")
	}

	out := ""
	for k, v := range balances {
		out += fmt.Sprintf("- %s: %d\n", k, v)
	}
	return out
}
