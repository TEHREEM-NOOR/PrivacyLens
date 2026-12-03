# PRIVACYLENS — M2-T01 Implementation Report
## Website Scanner Foundation and Security

**Milestone Task:** M2-T01 (Website Scanner Foundation & SSRF Security)  
**Date:** 2026-12-03

---

## 1. Objective & Scope

M2-T01 establishes the secure, reusable Playwright-based website scanning foundation without yet implementing cookie extraction, browser storage inspection, tracker matching, or frontend scanner pages (deferred to M2-T02+).

---

## 2. Files Created & Modified

### Created
- `backend/app/scanner/__init__.py` — Public scanner foundation exports.
- `backend/app/scanner/exceptions.py` — Sanitized exceptions (`ScannerError`, `InvalidTargetURLError`, `BlockedTargetError`, `ScanTimeoutError`, `ResourceLimitExceededError`).
- `backend/app/scanner/config.py` — Immutable `ScanConfig` loaded from `Settings` with safe timeouts, concurrency, port, and byte/request limits.
- `backend/app/scanner/url_security.py` — `URLSecurityValidator` and `ValidatedTarget` enforcing scheme, port, credential, hostname, IPv4/IPv6/CGNAT/link-local/metadata, DNS resolution, and DNS-rebinding protections.
- `backend/app/scanner/context.py` — `ScanContext` and `BlockedRequestRecord` tracking per-scan redirects, request counts, transfer bytes, and blocked requests.
- `backend/app/scanner/hooks.py` — `ScanLifecycleHooks` protocol and `NoOpScanHooks` extension points for M2-T02+ collectors.
- `backend/app/scanner/browser_manager.py` — `PlaywrightBrowserManager` managing headless Chromium, bounded concurrency (`asyncio.Semaphore`), and guaranteed isolated `BrowserContext` cleanup.
- `backend/app/scanner/base.py` — `ControlledWebsiteScanner` orchestrating pre-navigation validation, route-level SSRF & redirect interception, response byte limits, timeout guards, lifecycle hooks, and redacted logging.
- `backend/tests/security/test_scanner_url_security.py` — 42 SSRF, URL scheme, localhost, IPv4/IPv6, internal hostname, port, DNS resolution, and DNS rebinding tests.
- `backend/tests/unit/test_scanner_foundation.py` — 6 scanner & browser manager tests (bounded concurrency, context cleanup, blocked redirect interception, timeout handling, request/byte limits, hooks, clean navigation).

### Modified
- `backend/requirements.txt` — Added `playwright>=1.49.0,<2.0.0`.
- `backend/app/core/config.py` — Added `scanner_*` configuration fields to `Settings`.
- `.env.example` — Added `SCANNER_*` environment variables.
- `README.md` — Added Windows PowerShell Playwright Chromium installation step.
- `FEATURE_STATUS.md` & `docs/FEATURE_STATUS.md` — Updated M2-T01 feature status.

---

## 3. Dependencies

- `playwright>=1.49.0,<2.0.0` (installed `playwright==1.65.3` in `backend/.venv`).

### Windows PowerShell Installation Commands
```powershell
backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
backend\.venv\Scripts\playwright.exe install chromium
```

---

## 4. Security Measures Implemented

1. **Scheme & URL Hygiene:** Only `http` and `https` allowed; rejects `file`, `ftp`, `javascript`, `data`, `ws`, `gopher`, embedded credentials (`user:pass@host`), control characters, and ports outside `allowed_ports` (`(80, 443)` by default).
2. **Hostname & Internal Suffix Blocking:** Rejects `localhost`, `localhost.localdomain`, `ip6-localhost`, `metadata.google.internal`, single-label internal hostnames (`postgres`, `redis`, `metadata`), and internal suffixes (`.local`, `.internal`, `.localhost`, `.lan`, `.home`, `.corp`, `.intranet`, `.arpa`).
3. **Comprehensive IPv4 & IPv6 Filtering:** Blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), multicast, unspecified, reserved, and unwrapped IPv4-mapped/6to4 IPv6 literals (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`).
4. **DNS Resolution & DNS-Rebinding Defenses:** Resolves all A/AAAA records via `socket.getaddrinfo`, rejects targets if resolution fails or *any* address is non-public, and re-validates DNS both immediately before navigation and at `page.route("**/*", ...)` for every outbound/redirected request.
5. **Redirect, Timeout & Resource Limits:** Enforces `max_redirects` (default `5`), `max_requests` (default `150`), `max_response_bytes` (default `10 MB`), `max_total_bytes` (default `25 MB`), `navigation_timeout_ms` (default `15000 ms` + outer `asyncio.wait_for`), and `max_concurrency` (`2`).
6. **Isolated Contexts & Safe Logging:** Headless Chromium launches with service workers blocked and downloads disabled; contexts always close in `finally`; URL query strings are stripped before logging alongside `redact_mapping`.

---

## 5. Tests Executed & Exact Results

Command run after final edits:
```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -rs
```
Result:
- **`60 passed, 1 skipped` in `14.29s`**
  - `backend/tests/security/test_scanner_url_security.py`: **42 passed**
  - `backend/tests/unit/test_scanner_foundation.py`: **6 passed**
  - `backend/tests/unit/test_api_flows.py`: **4 passed**
  - `backend/tests/unit/test_auth_and_security.py`: **3 passed**
  - `backend/tests/unit/test_evidence_validation.py`: **5 passed**
  - `backend/tests/integration/test_postgres_integration.py`: **1 skipped** (PostgreSQL not reachable at `127.0.0.1:5432`)

---

## 6. Remaining Limitations

- Chromium browser binaries (`playwright install chromium`) have not been downloaded on this host during M2-T01; scanner runtime tests used controlled Playwright test doubles (`FakePlaywrightCM`) rather than launching a live Chromium process or hitting external websites.
- While route-level DNS revalidation catches DNS rebinding across requests/redirects, true socket-level IP pinning inside Chromium itself (`--host-resolver-rules`) is not enforced in M2-T01 (noted for hardening if high-risk untrusted multi-tenant scanning is exposed publicly).
- Cookie extraction, storage inspection, network observation persistence, tracker classification, and web-scan API/UI belong to M2-T02+.

---

## 7. Readiness for M2-T02

**Ready for M2-T02.** `ControlledWebsiteScanner`, `ScanLifecycleHooks`, `ScanContext`, `PlaywrightBrowserManager`, and `URLSecurityValidator` provide clean extension points (`on_before_navigate`, `on_request`, `on_response`, `on_after_navigate`) for M2-T02 to implement cookie/storage/network collectors normalized into `EvidenceRecord`.
