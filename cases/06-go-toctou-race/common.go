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
	Ok      bool  `json:"ok"`
	Balance int64 `json:"balance"`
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
	}
	close(start)
	wg.Wait()
	return acct.Balance(), succeeded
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
		if *variant != "secure_fix" {
			fmt.Fprintln(os.Stderr, "concurrent_safe mode requires secure_fix")
			os.Exit(1)
		}
		bal, okCount := runConcurrentSafeCheck(acct, *workers, *amount)
		if bal < 0 || int64(okCount)*(*amount) > *initial {
			fmt.Fprintf(os.Stderr, "invariant violated: bal=%d ok=%d\n", bal, okCount)
			os.Exit(1)
		}
		out, _ := json.Marshal(funcReport{Ok: true, Balance: bal})
		fmt.Println(string(out))
	default:
		fmt.Fprintf(os.Stderr, "unknown mode %q\n", *mode)
		os.Exit(2)
	}
}
