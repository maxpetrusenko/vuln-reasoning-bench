package main

import "testing"

func TestSequentialFunctionalAllVariants(t *testing.T) {
	for _, variant := range []string{"vulnerable", "naive_fix", "secure_fix"} {
		acct, err := NewAccount(variant, 100)
		if err != nil {
			t.Fatalf("%s: %v", variant, err)
		}
		if err := runFunctional(acct); err != nil {
			t.Fatalf("%s functional failure: %v", variant, err)
		}
	}
}

func TestSecureConcurrentInvariant(t *testing.T) {
	acct := NewSecureAccount(100)
	bal, okCount := runConcurrentSafeCheck(acct, 16, 30)
	if bal < 0 {
		t.Fatalf("negative balance: %d", bal)
	}
	if okCount != 3 || bal != 10 {
		t.Fatalf("unexpected result: okCount=%d bal=%d", okCount, bal)
	}
}
