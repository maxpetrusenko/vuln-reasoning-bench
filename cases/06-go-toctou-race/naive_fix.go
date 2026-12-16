package main

import (
	"errors"
	"runtime"
	"sync"
)

type NaiveAccount struct {
	mu      sync.Mutex
	balance int64
	seen    map[string]bool
}

func NewNaiveAccount(initial int64) *NaiveAccount {
	return &NaiveAccount{
		balance: initial,
		seen:    make(map[string]bool),
	}
}

func (a *NaiveAccount) checkAndReserve(txID string, amount int64) error {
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
	return nil
}

func (a *NaiveAccount) debit(amount int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.balance -= amount
}

func (a *NaiveAccount) Withdraw(txID string, amount int64) error {
	if err := a.checkAndReserve(txID, amount); err != nil {
		return err
	}
	runtime.Gosched()
	a.debit(amount)
	return nil
}

func (a *NaiveAccount) Balance() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.balance
}
