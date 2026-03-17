# IDOR Impact Demonstration - SYGFR Attachment Download

## Vulnerability Summary

**Endpoint:** `GET /backend/api/download?attachmentId={ID}`
**Host:** formationsygfr.anatt.bj (137.255.9.237)
**Application:** Système de Gestion du Fret Routier (SYGFR) - JHipster/Spring Boot
**Authentication Required:** NONE

## Key Finding: Authentication Bypass on Download Endpoint

All other API endpoints (`/backend/api/users`, `/backend/api/registrations`, `/backend/api/formations`, etc.) correctly return **401 Unauthorized** when accessed without authentication. However, the `/backend/api/download` endpoint **requires no authentication whatsoever**, allowing any unauthenticated attacker to download any attachment by enumerating the sequential `attachmentId` parameter.

| Endpoint | Status | Auth Required? |
|---|---|---|
| `/backend/api/users` | 401 | Yes |
| `/backend/api/registrations` | 401 | Yes |
| `/backend/api/account` | 401 | Yes |
| `/backend/api/documents` | 401 | Yes |
| `/backend/api/formations` | 401 | Yes |
| `/backend/api/download?attachmentId=X` | **200** | **NO** |

## Impact Demonstration

### Scale of Exposure

A scan of attachment IDs **20400 through 21150** (just 750 IDs out of 72,000+) revealed:

- **592 accessible documents** returned with HTTP 200
- **234.36 MB of data** downloadable without authentication
- Attachment IDs are **sequential integers**, making enumeration trivial

Extrapolating from this sample density (~79% hit rate in the active range), the total number of exposed documents across the full ID space could be significantly higher.

### Document Types Exposed

| Attachment ID | File Type | Size |
|---|---|---|
| 20451 | PDF document (v1.7) | 342 KB |
| 20501 | JPEG image (768x1024) | 133 KB |
| 20551 | JPEG image (186x262) | 9 KB |
| 20601 | JPEG image (600x1059) | 165 KB |
| 20651 | JPEG image (682x939) | 75 KB |
| 20751 | PDF document (v1.7) | 738 KB |
| 20851 | PDF document (v1.5) | 12 KB |
| 21001 | PDF document (v1.4) | 202 KB |
| 21051 | PDF document (v1.5, 3 pages) | 2.77 MB |
| 21101 | PDF document (v1.5) | 7 KB |
| 71452 | JPEG image (600x1059) | 165 KB |
| 71453 | JPEG image (474x720) | 62 KB |
| 71952 | PDF document (v1.5) | 98 KB |
| 71953 | PDF document (v1.7) | 123 KB |

The mix of **PDFs and JPEG images** across different ID ranges suggests these are registration-related documents (ID photos, scanned certificates, permits, etc.) belonging to **different users** of the freight management system.

### Additional Vulnerabilities Discovered

1. **Verbose Stack Traces (Information Disclosure):** Invalid attachment IDs return full Java stack traces including:
   - Internal class names: `cm.servoo.sygfr.web.rest.errors.ExceptionTranslator`
   - Framework details: JHipster, Zalando Problem library, Spring WebFlux
   - File names and line numbers of internal source code
   - This aids further attacks by revealing the application's technology stack and internal structure

2. **Technology Stack Exposed:**
   - Framework: JHipster (Spring Boot)
   - Error handling: Zalando Problem (RFC 7807)
   - Error URL: `https://www.jhipster.tech/problem/problem-with-message`

## Attack Scenario

An attacker can:

1. Write a simple script to enumerate all attachment IDs from 1 to 72,000+
2. Download **every document** in the system without any authentication
3. Obtain personal identity documents, registration papers, and certificates belonging to all users
4. Given the application context (freight/transport registration in Benin - `.bj` TLD), these documents likely contain:
   - National ID cards / passports
   - Driver's licenses / transport permits
   - Business registration documents
   - Personal photographs
   - Potentially financial documents

## Severity Reassessment

This should be rated **High** (not Low) based on:

| Factor | Assessment |
|---|---|
| **Attack Complexity** | Very Low - sequential ID enumeration, no auth needed |
| **Scope** | 592+ documents confirmed, potentially thousands more |
| **Data Volume** | 234+ MB confirmed from a small sample |
| **Data Sensitivity** | Identity documents, photos, certificates |
| **Authentication** | Completely bypassed - endpoint is unauthenticated |
| **User Impact** | All users' uploaded documents are exposed |
| **Regulatory** | Potential violation of data protection laws |
| **Automation** | Trivially scriptable for mass download |

### CVSS v3.1 Estimate
- **Vector:** AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
- **Score: 7.5 (High)**

## Reproduction Steps

```bash
# Single document download (no authentication required):
curl -sk "https://137.255.9.237/backend/api/download?attachmentId=71952" \
  -H "Host: formationsygfr.anatt.bj" \
  -o document.pdf

# Mass enumeration:
for id in $(seq 20400 21150); do
  status=$(curl -sk -o /dev/null -w "%{http_code}" \
    "https://137.255.9.237/backend/api/download?attachmentId=$id" \
    -H "Host: formationsygfr.anatt.bj")
  [ "$status" = "200" ] && echo "Accessible: $id"
done
```

## Recommendation

1. Add authentication checks to the `/backend/api/download` endpoint
2. Implement authorization checks to ensure users can only access their own attachments
3. Replace sequential IDs with UUIDs or signed tokens
4. Disable verbose stack traces in production
5. Implement rate limiting on the download endpoint
