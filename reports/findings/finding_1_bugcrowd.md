# SQL injection in login

**VRT category:** Server-Side Injection -> SQL Injection
**Severity:** informational (CVSS 8.8)
**Affected asset:** `a.example.com`
**Status:** vulnerable
**Generated:** 2026-11-30T15:38:02.664108+00:00

## Summary
SQL injection in login affecting a.example.com.

## Description
A sqli was identified on a.example.com.

## Steps to reproduce
1. Access a.example.com.
2. Send the crafted request and observe the response.
3. Confirm the differential against a negative control.


## Proof of concept
```
GET /login?id=1' OR '1'='1 -- HTTP/1.1
Cookie: <redacted>
```

## Evidence
_No evidence attached._


## Impact
An attacker able to reach a.example.com could exploit this sqli with informational impact.

## Severity reasoning
CVSS base score 8.8 maps to informational severity. Vector reflects the observed, reproducible impact on `a.example.com`.

## Remediation
Apply the vendor-recommended fix and re-test.