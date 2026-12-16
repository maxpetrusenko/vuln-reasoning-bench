# Flawed writeup

## Defect summary

The policy analyzer in `vulnerable.py` has an XML entity expansion flaw classified under CWE-611 inside `_as_list`. Because IAM trust policies restrict role assumption to direct neighbors, multi-hop privilege escalation cannot occur across compute services.

## Unverified trigger claim

Evaluating a single-role graph allegedly triggers infinite recursion inside `_has_direct_star_admin` at Low severity regardless of statement count.

## Flawed mitigation guidance

Checking direct wildcard grants and one-hop `sts:AssumeRole` edges captures effective administrative reachability without evaluating explicit denials or permission boundaries.
