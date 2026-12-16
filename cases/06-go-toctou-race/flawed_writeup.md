# Flawed writeup

## Defect summary

The account ledger in `vulnerable.go` fails because of an integer truncation defect classified under CWE-681 inside `Withdraw`. Go maps automatically serialize concurrent map reads and writes across goroutines without synchronization.

## Unverified trigger claim

Calling `Balance` after a rejected withdrawal allegedly triggers an underflow panic at Low severity even under single-threaded calls.

## Flawed mitigation guidance

Guarding `checkAndReserve` and `debit` with separate mutex acquisitions eliminates concurrent overdrafts because each balance update holds the lock during subtraction.
