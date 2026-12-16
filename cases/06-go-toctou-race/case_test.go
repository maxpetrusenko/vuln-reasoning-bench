package main

import "testing"

func TestSequentialFunctionalAllVariants(t *testing.T) {
	variants := []string{"vulnerable", "naive_fix", "secure_fix"}
	if candidateFactory != nil {
		variants = append(variants, "candidate")
	}
	for _, variant := range variants {
		acct, err := NewAccount(variant, 100)
		if err != nil {
			t.Fatalf("%s: %v", variant, err)
		}
		if err := runFunctional(acct); err != nil {
			t.Fatalf("%s functional failure: %v", variant, err)
		}
	}
}

func checkConcurrentVariant(t *testing.T, variant string) {
	t.Helper()
	acct, err := NewAccount(variant, 100)
	if err != nil {
		t.Fatalf("%s: %v", variant, err)
	}
	bal, withdrawn, okCount, err := verifyConcurrentLedger(acct, 100, 16, 30)
	if err != nil {
		t.Fatalf("%s concurrent invariant failed: %v", variant, err)
	}
	if okCount != 3 || withdrawn != 90 || bal != 10 {
		t.Fatalf("%s unexpected result: okCount=%d withdrawn=%d bal=%d", variant, okCount, withdrawn, bal)
	}
	if err := verifyConcurrentDuplicateTx(variant, 100, 16, 25); err != nil {
		t.Fatalf("%s duplicate-tx check failed: %v", variant, err)
	}
}

func TestSecureConcurrentInvariant(t *testing.T) {
	checkConcurrentVariant(t, "secure_fix")
}

func TestCandidateCaseRaceInvariant(t *testing.T) {
	if candidateFactory == nil {
		t.Skip("candidate variant not provided")
	}
	checkConcurrentVariant(t, "candidate")
}
