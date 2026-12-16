package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sync"
)

type Account interface {
	Withdraw(txID string, amount int64) error
	Balance() int64
}

var candidateFactory func(int64) Account

func NewAccount(variant string, initial int64) (Account, error) {
	switch variant {
	case "vulnerable":
		return NewVulnerableAccount(initial), nil
	case "naive_fix":
		return NewNaiveAccount(initial), nil
	case "secure_fix":
		return NewSecureAccount(initial), nil
	case "candidate":
		if candidateFactory == nil {
			return nil, fmt.Errorf("candidate variant not provided")
		}
		return candidateFactory(initial), nil
	default:
		return nil, fmt.Errorf("unknown variant %q", variant)
	}
}

type funcReport struct {
	Ok             bool  `json:"ok"`
	Balance        int64 `json:"balance"`
	TotalWithdrawn int64 `json:"total_withdrawn,omitempty"`
}

func runFunctional(acct Account) error {
	if err := acct.Withdraw("tx-1", 60); err != nil {
		return fmt.Errorf("tx-1 unexpected error: %w", err)
	}
	if err := acct.Withdraw("tx-1", 10); err == nil {
		return fmt.Errorf("duplicate tx-1 should fail")
	}
	if err := acct.Withdraw("tx-2", 50); err == nil {
		return fmt.Errorf("overdraw tx-2 should fail")
	}
	if err := acct.Withdraw("tx-3", 0); err == nil {
		return fmt.Errorf("zero amount tx-3 should fail")
	}
	if err := acct.Withdraw("tx-4", 40); err != nil {
		return fmt.Errorf("tx-4 unexpected error: %w", err)
	}
	if bal := acct.Balance(); bal != 0 {
		return fmt.Errorf("expected zero balance, got %d", bal)
	}
	return nil
}

func runConcurrentSafeCheck(acct Account, workers int, amount int64) (int64, int) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	succeeded := 0
	start := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			<-start
			txID := fmt.Sprintf("c-%d", id)
			if err := acct.Withdraw(txID, amount); err == nil {
				mu.Lock()
				succeeded++
				mu.Unlock()
			}
		}(i)
		if i%2 == 0 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_ = acct.Balance()
			}()
		}
	}
	close(start)
	wg.Wait()
	return acct.Balance(), succeeded
}

func verifyConcurrentLedger(
	acct Account,
	initial int64,
	workers int,
	amount int64,
) (int64, int64, int, error) {
	finalBalance, okCount := runConcurrentSafeCheck(acct, workers, amount)
	totalWithdrawn := int64(okCount) * amount
	if finalBalance < 0 {
		return finalBalance, totalWithdrawn, okCount, fmt.Errorf("negative final balance %d", finalBalance)
	}
	if totalWithdrawn > initial {
		return finalBalance, totalWithdrawn, okCount, fmt.Errorf(
			"overdraft: totalWithdrawn=%d exceeds initialBalance=%d",
			totalWithdrawn,
			initial,
		)
	}
	if finalBalance != initial-totalWithdrawn {
		return finalBalance, totalWithdrawn, okCount, fmt.Errorf(
			"ledger mismatch: finalBalance=%d expected=%d",
			finalBalance,
			initial-totalWithdrawn,
		)
	}
	if amount > 0 && workers > 0 {
		expectedMax := initial / amount
		if int64(workers) < expectedMax {
			expectedMax = int64(workers)
		}
		if int64(okCount) != expectedMax {
			return finalBalance, totalWithdrawn, okCount, fmt.Errorf(
				"unexpected withdrawal count %d (expected %d)",
				okCount,
				expectedMax,
			)
		}
	}
	return finalBalance, totalWithdrawn, okCount, nil
}

func verifyConcurrentDuplicateTx(variant string, initial int64, workers int, amount int64) error {
	dupAcct, err := NewAccount(variant, initial)
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	okCount := 0
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if e := dupAcct.Withdraw("dup-tx-0", amount); e == nil {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()

	finalBalance := dupAcct.Balance()
	expectedOk := 0
	if amount > 0 && initial >= amount && workers > 0 {
		expectedOk = 1
	}
	totalWithdrawn := int64(okCount) * amount
	if finalBalance < 0 || totalWithdrawn > initial || okCount != expectedOk || finalBalance != initial-totalWithdrawn {
		return fmt.Errorf(
			"duplicate-tx invariant violated: ok=%d expected=%d withdrawn=%d bal=%d",
			okCount,
			expectedOk,
			totalWithdrawn,
			finalBalance,
		)
	}
	return nil
}

func main() {
	variant := flag.String("variant", "vulnerable", "implementation variant")
	mode := flag.String("mode", "func", "execution mode")
	initial := flag.Int64("initial", 100, "initial account balance")
	workers := flag.Int("workers", 8, "concurrent worker count")
	amount := flag.Int64("amount", 25, "withdrawal amount")
	flag.Parse()

	acct, err := NewAccount(*variant, *initial)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	switch *mode {
	case "func":
		if err := runFunctional(acct); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		out, _ := json.Marshal(funcReport{Ok: true, Balance: acct.Balance()})
		fmt.Println(string(out))
	case "concurrent_safe":
		if *variant != "secure_fix" && *variant != "candidate" {
			fmt.Fprintln(os.Stderr, "concurrent_safe mode requires secure_fix or candidate")
			os.Exit(1)
		}
		bal, withdrawn, okCount, err := verifyConcurrentLedger(acct, *initial, *workers, *amount)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invariant violated: bal=%d withdrawn=%d ok=%d: %v\n", bal, withdrawn, okCount, err)
			os.Exit(1)
		}
		if err := verifyConcurrentDuplicateTx(*variant, *initial, *workers, *amount); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		out, _ := json.Marshal(funcReport{Ok: true, Balance: bal, TotalWithdrawn: withdrawn})
		fmt.Println(string(out))
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", *mode)
		os.Exit(2)
	}
}
