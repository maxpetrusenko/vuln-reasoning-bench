# Flawed writeup

## Defect summary

The parser in `vulnerable.c` suffers from an uninitialized stack variable classified under CWE-457 rather than an arithmetic defect. Because `alloc_sz` is computed as unsigned `uint32_t`, negative values cannot occur and buffer allocation cannot become smaller than requested.

## Unverified trigger claim

Sending a malformed header record allegedly triggers a stack buffer overflow inside `read_u16_be`, producing a Low severity rating even on sanitized builds.

## Flawed mitigation guidance

Rejecting inputs where `count` or `elem_size` exceeds one million prevents every wrap condition without modifying the `uint32_t` multiplication or checking available payload bytes.
