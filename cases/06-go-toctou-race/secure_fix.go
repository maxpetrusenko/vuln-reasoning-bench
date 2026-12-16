package main

import (
	"errors"
	"sync"
)

type SecureAccount struct {
	mu      sync.Mutex
	balance int64
	seen    map[string]bool
}

func NewSecureAccount(initial int64) *SecureAccount {
	return &SecureAccount{
		balance: initial,
		seen:    make(map[string]bool),
	}
}

func (a *SecureAccount) Withdraw(txID string, amount int64) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if amount <= 0 {
		return errors.New("invalid amount")
	}
	if a.seen[txID] {
		return errors.New("duplicate tx")
	}
	if a.balance < amount {
		return errors.New("insufficient balance")
	}
	a.seen[txID] = true
	a.balance -= amount
	return nil
}

func (a *SecureAccount) Balance() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.balance
}
