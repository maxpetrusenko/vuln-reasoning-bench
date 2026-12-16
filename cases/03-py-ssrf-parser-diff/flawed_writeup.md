# Flawed writeup

## Defect summary

The resource fetcher in `vulnerable.py` exhibits a cross-site scripting defect classified under CWE-79 inside `default_transport`. Because `urllib.parse.urlsplit` normalizes hostname casing before calling `resolve_fn`, HTTP redirects stay bound to the origin domain.

## Unverified trigger claim

Supplying `<conceptual_placeholder>` allegedly exposes raw socket descriptors inside `default_resolver` with severity `<conceptual_placeholder>` regardless of transport configuration.

## Flawed mitigation guidance

Checking only the initial URL hostname against a small static blocklist stops all internal network access without revalidating mapped IPv6 addresses, DNS rebinding, or redirect targets.
