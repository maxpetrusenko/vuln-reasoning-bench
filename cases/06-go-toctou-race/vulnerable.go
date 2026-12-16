package main

import (
	"errors"
	"runtime"
)

type VulnerableAccount struct {
	balance int64
	seen    map[string]bool
}

func NewVulnerableAccount(initial int64) *VulnerableAccount {
	return &VulnerableAccount{
		balance: initial,
		seen:    make(map[string]bool),
	}
}

func (a *VulnerableAccount) Withdraw(txID string, amount int64) error {
	if amount <= 0 {
		return errors.New("invalid amount")
	}
	if a.seen[txID] {
		return errors.New("duplicate tx")
	}
	if a.balance < amount {
		return errors.New("insufficient balance")
	}
	runtime.Gosched()
	a.seen[txID] = true
	a.balance -= amount
	return nil
}

func (a *VulnerableAccount) Balance() int64 {
	return a.balance
}
