# PRIVACYLENS — M2-T03 Implementation Report
## Tracker Intelligence & Evidence Integration

**Milestone Task:** M2-T03 (Tracker Intelligence & Evidence Integration)  
**Date:** 2026-12-03

---

## 1. Summary

M2-T03 assesses M2-T02 collection observations against a small, cited tracker and provider seed. A hostname becomes `known_tracker` or `known_provider` only when it equals a listed domain or falls under a subdomain rule that the seed sets explicitly. Every other usable hostname stays `unknown`. A missing or invalid hostname stays `not_assessed`.

Assessments are attached in memory on `ScanExecutionResult.tracker_intelligence`. Original cookie, network, and resource observations are not rewritten. Matches become `INFERRED` evidence only when a caller supplies an existing `target_id`. This task does not insert `tracker_domains` or `evidence_records` rows.

The implementation prompt ended mid-sentence at "If the current scanner lifecycle". The scanner still has no user id or website id, so persistence was not added and those identifiers were not invented. That matches the M2-T02 report: artifact rows wait until a later scan-persistence task has real foreign keys.

---

## 2. Plan From the Repository

Inspection before coding:

- M2-T02 already returns `WebsiteCollectionResult` on `ScanExecutionResult.collection`, with `tracker_classification`, `tracking_assessment`, and `malicious_assessment` frozen at `not_assessed`.
- `tracker_domains` already has `domain`, `company`, `category`, `known_purpose`, `related_domains`, `evidence_source`, `source_reliability`, and `last_verified_at`. No new table was added. Seed rows map onto those columns through `registry_fields()` and stay in memory.
- Evidence already validates `OBSERVED`, `DECLARED`, `INFERRED`, and `UNKNOWN` through `EvidenceCreate`. `UNKNOWN` confidence must be at most 0.5. Collectors must not open a database session.
- `app.scanner.party.normalize_hostname` already lowercases hosts, strips trailing dots and a cookie leading dot, and recognizes IP addresses. `site_key` uses a short homemade suffix list and is not used for tracker identity.
- `requirements.txt` has no public-suffix library. A homemade public-suffix parser was not added.
- Risk and ML models exist for later milestones and were not used.

---

## 3. Files Created and Modified

### Created

- `backend/app/intelligence/__init__.py` — Intelligence package.
- `backend/app/intelligence/trackers/dataset.py` — Versioned seed, provenance, and `registry_fields()`.
- `backend/app/intelligence/trackers/matching.py` — Exact and explicit-subdomain matcher.
- `backend/app/intelligence/trackers/models.py` — Assessment records and fixed confidence bases.
- `backend/app/intelligence/trackers/engine.py` — `TrackerIntelligenceEngine`.
- `backend/app/intelligence/trackers/evidence.py` — `TrackerAssessmentEvidenceCollector`.
- `backend/app/intelligence/trackers/__init__.py` — Public exports.
- `backend/tests/unit/test_tracker_intelligence.py` — Matcher, seed, evidence, and scanner tests.
- `docs/M2_T03_IMPLEMENTATION_REPORT.md` — This report.

### Modified

- `backend/app/scanner/base.py` — `ScanExecutionResult.tracker_intelligence`, assessed after collection export on the success and `ScannerError` paths.
- `FEATURE_STATUS.md` — M2-T03 marked `TESTED`.
- `docs/FEATURE_STATUS.md` — Same status, split out from the old M2-T03+ row.

---

## 4. Dataset

Version `2026.12.03`, updated `2026-12-03T00:00:00Z`. The license note states this is an original PRIVACYLENS seed. EasyList, EasyPrivacy, Disconnect, and Tracker Radar are not copied. `last_verified_at` is that authoring date. A scan does not re-fetch the vendor pages.

| Domain | Provider name | Category | Classification | Subdomains |
|---|---|---|---|---|
| `google-analytics.com` | Google Analytics | analytics | known_tracker | yes |
| `googletagmanager.com` | Google Tag Manager | functional | known_provider | yes |
| `doubleclick.net` | Google advertising | advertising | known_tracker | yes |
| `connect.facebook.net` | Meta Pixel | advertising | known_tracker | no |
| `hotjar.com` | Hotjar | session_replay | known_tracker | yes |
| `www.clarity.ms` | Microsoft Clarity | session_replay | known_tracker | no |
| `plausible.io` | Plausible | analytics | known_tracker | no |
| `cdnjs.cloudflare.com` | cdnjs | content_delivery | known_provider | no |
| `cdn.jsdelivr.net` | jsDelivr | content_delivery | known_provider | no |

Each row stores an `https://` vendor URL in `evidence_source` and `source_reliability=high`. Provider names are the product names on those pages. `google.com`, `facebook.com`, `facebook.net`, and the apex `jsdelivr.net` are not listed, so they stay unknown. `analytics.google.com` is also unknown: the seed does not guess it from the Google Analytics name.

---

## 5. Matching

`DomainMatcher` normalizes with `normalize_hostname`. Comparison is exact equality first, then the longest dataset domain whose entry sets `match_subdomains` and for which the host ends with `"." + domain`.

That rejects `example-tracker.com`, `nottracker.com`, and `tracker.com.evil.com` against `tracker.com`. A child of `connect.facebook.net` does not match, because that row disables subdomain matching. IP addresses return no match and are classified `unknown`. Invalid hostnames are classified `not_assessed` before matching, and the raw invalid string is not copied into the assessment.

---

## 6. Assessment

The engine reads cookies, network requests, and external resources. Storage keys are not name-matched. A cookie named `_ga` on `example.com` stays `unknown`.

Each `TrackerAssessment` includes an assessment id, observed and normalized hostnames, observation type (`cookie`, `network_request`, or `external_resource`), party status, matched provider and category when a rule hits, classification, detection method, confidence, confidence basis, dataset version, source reference, observation reference, and timestamp. `personal_data_transmission` stays `not_determined`. `malicious_assessment` stays `not_assessed`.

| Situation | Status | Detection method | Confidence |
|---|---|---|---|
| Exact listed host | dataset classification | `tracker_dataset_exact_domain` | 0.9 |
| Explicit subdomain rule | dataset classification | `tracker_dataset_explicit_subdomain` | 0.8 |
| Usable host, no rule | `unknown` | `tracker_dataset_no_match` | 0.4 |
| No usable hostname | `not_assessed` | `tracker_assessment_insufficient_input` | 0.2 |

Confidence is fixed by match kind. 0.9 is below 1.0 because a domain listing does not observe a tracking action or a personal-data transmission. 0.8 is below an exact listing because the child host is not written out verbatim. Unknown and not-assessed stay at or below 0.5 so they can be `UNKNOWN` evidence. The basis string is stored on the assessment.

A third-party request, a script URL, or a cookie does not by itself become a tracker. The original observation literals stay `not_assessed`.

`enable_collection=False` leaves both `collection` and `tracker_intelligence` empty. A pre-browser URL rejection also leaves `tracker_intelligence` empty. A `ScannerError` after collection has started assesses whatever observations were exported.

---

## 7. Evidence Integration

`TrackerAssessmentEvidenceCollector` subclasses `BaseEvidenceCollector`. `collect` returns `[]` when the payload has no collection. Otherwise it assesses that collection and builds `EvidenceCreate` records.

| Classification | Evidence type |
|---|---|
| `known_tracker`, `known_provider` | `INFERRED` |
| `unknown`, `not_assessed` | `UNKNOWN` |

Browser facts are not copied over as `OBSERVED` tracker findings. The evidence record points at the observation through hostname, observation type, party, and observation reference. It does not store cookie values, storage values, or query strings. `source` is `privacylens_tracker_dataset`. `source_reference` is the vendor URL for a match, or `dataset:{version}` otherwise. `detection_method`, confidence, basis, dataset version, and `assessment_id` are kept in the record. `user_id` is not a field on `EvidenceCreate` and is not generated. `target_id` and `scan_id` are the caller's values. Validation still runs through `EvidenceCreate`, including the `UNKNOWN` confidence cap.

---

## 8. Test Results

Command:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -rs --tb=line
```

**79 passed, 2 skipped, 0 failed** in 12.06 seconds.

The 6 new tests cover dataset provenance, substring rejection, exact versus explicit subdomain rules, IP and invalid hosts, seed lookalikes (`analytics.google.com`, `google.com`, `jsdelivr.net`, `clarity.ms`, `www.connect.facebook.net`), a first-party `_ga` cookie staying unknown, missing hostnames staying `not_assessed`, evidence epistemic types, caller-supplied ids, and a mocked scanner attachment where `example.com` stays unknown and cookie `tracker_classification` stays `not_assessed`.

Skipped tests, both pre-existing:

1. `test_real_chromium_collects_local_page_metadata` — Chromium is not installed.
2. `test_alembic_migrations_and_live_postgres_flow` — PostgreSQL is not reachable at `127.0.0.1:5432`.

M2-T03 status is `TESTED`, not `VERIFIED`. There is no scan API, no frontend, no live browser run, and no database write.

---

## 9. Known Limitations

- The seed is nine cited hosts. Unlisted services, including `analytics.google.com`, stay unknown on purpose.
- Subdomains match only when that row sets `match_subdomains`.
- No public-suffix library is used. The matcher does not invent a registrable domain.
- Storage keys are not tracker evidence.
- A match does not show that personal data was transmitted and is not a maliciousness finding.
- Assessments are not written to `tracker_domains`, `cookies.tracker_domain_id`, `network_observations.tracker_domain_id`, or `evidence_records`.
- `last_verified_at` is the dataset authoring date, not a per-scan page fetch.

---

## 10. Unresolved Issues

- The task prompt was truncated at the scanner-lifecycle sentence. Persistence was omitted because the scanner has no user or website id.
- Real Chromium verification is still pending.
- Live PostgreSQL execution is still pending and is not required for these in-memory assessments.

No M2-T03 test is currently failing.

---

## 11. Next Milestone

**A later M2 task can begin.** M2-T03 did not start the scan API, frontend, Android work, the extension, or LLM analysis. Those remain planned.
