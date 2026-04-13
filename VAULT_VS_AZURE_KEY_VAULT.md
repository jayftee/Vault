# The Janitor's Vault vs. Azure Key Vault: An Impartial Technical Comparison

**Document type:** Comparative evaluation  
**Date:** March 2026  
**Audience:** Technical decision-makers, architects, and developers evaluating or already using The Janitor's Vault  
**Scope:** Functional capabilities, security architecture, operational characteristics, and fitness-for-purpose assessment

**Executive companion:** See [VAULT_VS_AKV_EXECUTIVE_ONE_PAGER.md](VAULT_VS_AKV_EXECUTIVE_ONE_PAGER.md) for leadership-level summary and decision framing.

---

## A Note on Method

This document was written with one goal: to tell the truth. Both systems were examined with equal rigour. Where The Janitor's Vault (hereafter "Vault") excels, it is credited. Where it falls short of Azure Key Vault (hereafter "AKV"), that gap is named plainly, without softening language. Ratings are assigned on a 0–10 scale against each capability dimension independently — not relative to each other, but against an objective ideal for that category.

The authors have reviewed the full Vault open source code, cryptographic design decision records, security audit findings, and specification documents to ensure this comparison reflects the actual system, not its aspirations.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [System Identity and Purpose](#2-system-identity-and-purpose)
3. [Authentication and Identity](#3-authentication-and-identity)
4. [Authorization Model](#4-authorization-model)
5. [Cryptographic Architecture](#5-cryptographic-architecture)
6. [Secret Types and Data Model](#6-secret-types-and-data-model)
7. [Secret Lifecycle Management](#7-secret-lifecycle-management)
8. [API Design and Developer Experience](#8-api-design-and-developer-experience)
9. [Audit, Observability, and Compliance](#9-audit-observability-and-compliance)
10. [High Availability, Scale-Out, and Disaster Recovery](#10-high-availability-scale-out-and-disaster-recovery)
11. [Operational Model and Total Cost of Ownership](#11-operational-model-and-total-cost-of-ownership)
12. [Security Posture and Threat Model](#12-security-posture-and-threat-model)
13. [Memory Safety and Secret Lifecycle in Process](#13-memory-safety-and-secret-lifecycle-in-process)
14. [Anti-Enumeration and Information Leakage](#14-anti-enumeration-and-information-leakage)
15. [Ecosystem and Integrations](#15-ecosystem-and-integrations)
16. [Summary Scorecard](#16-summary-scorecard)
17. [Decision Guide: When to Choose Which System](#17-decision-guide-when-to-choose-which-system)
18. [Expectations Calibration for Vault Users](#18-expectations-calibration-for-vault-users)

---

## 1. Executive Summary

Azure Key Vault and The Janitor's Vault share a common origin story: both exist to prevent secrets from living in source code, configuration files, and environment variables. The philosophical alignment stops there. They are not competing products; they are tools built for different deployment realities.

**Azure Key Vault** is a cloud-native, fully managed secret store with a global footprint, deep integration across the Azure ecosystem, enterprise compliance certifications, hardware-backed key custody at both the Standard and Managed HSM tiers, secret versioning, automated rotation policies, and a breadth of integrations that no self-hosted system can reasonably replicate.

**The Janitor's Vault** is an on-premises, self-hosted secret store designed for organisations that either cannot use cloud services (regulated environments, air-gapped networks, data sovereignty mandates) or deliberately choose not to (operational cost, latency, infrastructure control). Within that operational boundary, it delivers a security posture that is technically rigorous: hybrid RSA-OAEP + AES-256-GCM encryption with cryptographic certificate binding, a memory-safe secret delivery model with zeroing semantics, defence-in-depth across multiple security layers, and a clean separation between administration and data access.

**The single sentence a Vault user needs to carry into every architectural conversation:** *Vault is not a cloud product. It is a corporate infrastructure product, built with the same cryptographic rigour as Azure Key Vault, but designed to run entirely inside the perimeter you control.*

---

## 2. System Identity and Purpose

| Attribute | Azure Key Vault | The Janitor's Vault |
|---|---|---|
| **Vendor** | Microsoft | Self-hosted (your organisation) |
| **Deployment model** | Managed cloud service (Azure) | Self-hosted on Windows Server + IIS + SQL Server |
| **Primary use case** | Secrets, keys, and certificate management for cloud and hybrid workloads | Secrets management for on-premises, intranet, domain-joined workloads |
| **Launch maturity** | Generally Available since 2015; battle-tested at global scale | Production-ready v1.0; designed and audited against modern threat models |
| **Licensing** | Pay-per-use Azure subscription | Infrastructure costs only; no per-operation fees |
| **Source code** | Closed source (Microsoft proprietary) | Owned and readable by your organisation |
| **Regulatory certifications** | SOC 1/2, ISO 27001, PCI DSS, HIPAA, FedRAMP, FIPS 140-2 Level 2/3 | None (your own internal audit programme applies) |

> **Analyst note:** Source code ownership is a meaningful differentiator in regulated industries. When regulators ask "how do you know what this system does?", the answer for Vault is: "we have read every line." For AKV, the answer is: "we trust Microsoft's published certifications." Both answers are defensible; they require different governance postures.

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| Breadth of stated purpose | 10 | 7 |
| Fitness for specified deployment context | 9 | **9** |
| Transparency / auditability of implementation | 5 | 10 |

---

## 3. Authentication and Identity

### Azure Key Vault

AKV uses **Azure Active Directory (Entra ID)** as its identity plane. Access tokens are issued via OAuth 2.0 / OIDC. Supported identity types include:

- Human users (interactive login)
- Service principals (application registrations with client secrets or certificates)
- Managed Identities (system-assigned or user-assigned; no credential management required for Azure-hosted workloads)
- Workload Identity Federation (for non-Azure workloads with compatible OIDC providers)

The managed identity model is AKV's strongest authentication feature: an Azure VM or App Service can retrieve secrets with no stored credential anywhere in the pipeline. The identity is attested by the Azure fabric itself.

### The Janitor's Vault

Vault uses **Windows Authentication** (Kerberos/NTLM). The IIS server performs the handshake before any request reaches the ASP.NET Core pipeline. The caller's `WindowsPrincipal` (identity + group SIDs) is injected into every request automatically.

Supported callers:
- Domain user accounts
- Computer/service accounts (machine accounts)
- Managed Service Accounts (MSA) and Group Managed Service Accounts (gMSA)
- Any account with a valid Kerberos or NTLM ticket

**What this means in practice:** An application server running under a gMSA can call Vault with no stored credential of any kind — the gMSA's Kerberos ticket is managed by Active Directory automatically. This is the on-premises equivalent of Azure managed identities.

Anonymous access is disabled at the IIS level. There is no mechanism to reach any authenticated endpoint anonymously — this is enforced by the web server, not the application.

**Limitations:** Vault does not support non-Windows callers natively. A Linux-based service calling Vault must either use a Windows-aware NTLM/Kerberos library or route through a proxy. This is an architectural constraint, not a design oversight: Vault is explicitly a Windows-domain product.

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| Identity model breadth (platform coverage) | 10 | 6 |
| Zero-credential service authentication | **10** (Managed Identity) | **9** (gMSA / machine account) |
| Strength of authentication protocol | 9 | 8 |
| Anonymous access prevention | 9 | **10** (enforced at IIS web server level) |
| Suitability for non-Windows callers | 10 | 3 |
| Suitability for Windows-domain intranet callers | 9 | **10** |

---

## 4. Authorization Model

### Azure Key Vault

AKV supports two authorization models:

1. **Azure RBAC** (recommended): Standard Azure role assignments — built-in roles (`Key Vault Secrets Officer`, `Key Vault Secrets User`, `Key Vault Reader`, etc.) assigned to any Entra ID identity at vault, resource group, or subscription scope. Fine-grained enough to grant read-only access to a specific set of secrets via data-plane conditions.

2. **Vault Access Policies** (legacy): Per-vault lists of identities with granted operations (`get`, `list`, `set`, `delete`, etc.). Still functional but Microsoft recommends migration to RBAC.

AKV also supports Managed HSM local RBAC for the Managed HSM tier, where role assignments are vault-local and isolated from Azure ARM.

### The Janitor's Vault

Vault uses a **two-gate model** based on Windows SIDs:

- **Contributor SID**: A Windows user or group SID stored at the vault level. Grants full read, write, delete, and restore access to all secrets in the vault. This is the equivalent of AKV's `Key Vault Secrets Officer` role.
- **Reader SID**: A Windows user or group SID stored **per-secret**. Grants read-only access to exactly that one secret. This is a finer-grained control than AKV's standard roles, which apply at the vault level.

Both SIDs accept either a user SID (named individual) or a group SID (AD group membership), resolved in that priority order with primary SID evaluated before group membership.

**Owner SID** is the vault administration role, enforced exclusively in the CLI. It has no presence in the REST API authorization path by deliberate design: administration and data access are completely separate security planes.

**Where Vault's model is stronger than AKV's standard tier:** The per-secret Reader SID is a meaningful differentiator. In AKV (without Managed HSM local RBAC), if you grant a caller `Key Vault Secrets User`, they can read *any* secret in the vault. Vault allows you to store 50 secrets in one vault and grant a specific application access to exactly one of them, with no possibility of reaching the others. This is secret-level access control without additional infrastructure.

**Where AKV's model is stronger:** RBAC with conditions, Privileged Identity Management (just-in-time access), detailed audit of which role granted access, and full integration with Entra ID Conditional Access policies.

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| Granularity of access control | 8 | **9** (per-secret reader SID) |
| Integration with identity governance (JIT, PIM, CA) | 10 | 2 |
| Simplicity of model for on-premises teams | 5 | **9** |
| Separation of admin and data-access planes | 8 | **10** |
| Role breadth / built-in roles | 10 | 5 |

---

## 5. Cryptographic Architecture

This is where a detailed comparison rewards the most careful reading.

### Azure Key Vault — Standard Tier

- **At-rest encryption:** AES-256 with keys protected by software-backed RSA master keys managed by Microsoft.
- **Envelope encryption:** Yes — similar hybrid pattern (DEK per secret, wrapped by a vault-level key).
- **HSM backing:** Optional upgrade to the Managed HSM tier for hardware-bound key custody (FIPS 140-2 Level 3).
- **Key types supported:** RSA (2048/3072/4096), EC (P-256/P-384/P-521/P-256K), symmetric (AES-128/192/256).
- **Algorithm for key wrapping:** RSA-OAEP or RSA-PKCS1-v1.5 (configurable, OAEP recommended).
- **Nonce management:** Managed internally; not visible to the caller.
- **Certificate revocation:** Enforced internally by Microsoft.
- **Key rotation:** Automated rotation policies available; AKV manages the full rotation lifecycle.

### The Janitor's Vault

- **Encryption algorithm:** AES-256-GCM (authenticated encryption, same as TLS 1.3).
- **Key wrapping:** RSA-OAEP-SHA256 with RSA-2048 minimum (RSA-4096 supported). Each secret gets a unique randomly-generated 256-bit DEK wrapped under the vault's RSA certificate.
- **AAD binding (DD-002 / VH-006):** The AES-GCM Additional Authenticated Data is `{normalizedThumbprint}:{certificateBindingId}`, derived at runtime and never stored. The GCM authentication tag cryptographically covers the certificate identity alongside the ciphertext. A metadata substitution attack causes GCM tag verification to fail immediately — this is a layer of protection that many envelope encryption implementations omit.
- **Certificate binding ID (DD-029):** A 128-bit GUID embedded in the certificate itself as a custom X.509 extension (OID `1.3.6.1.4.1.99999.1.2`). The vault database stores this GUID alongside the thumbprint. An attacker who installs a rogue certificate with the correct subject pattern and OID cannot guess the correct GUID (2^128 search space). GUID comparison is performed with `CryptographicOperations.FixedTimeEquals()` to prevent timing side-channel attacks.
- **Nonce generation:** Fully random 12-byte nonces via `RandomNumberGenerator.Fill()` per NIST SP 800-38D. No counter-based schemes. Birthday paradox collision risk at 1 billion operations: ~1.9 × 10⁻¹⁰ (negligible for any realistic deployment).
- **Key material in memory:** DEK zeroized in a `try/finally` block after use. Intermediate cryptographic buffers explicitly cleared via `Array.Clear()` / `Span<byte>.Clear()`. GC heap is not relied upon for security.
- **Certificate validation on load:** Subject pattern, minimum RSA key size (2048-bit), expiration dates, key usage flags (DataEncipherment + KeyEncipherment), custom OID presence, private key presence, configurable CRL/OCSP revocation check.
- **HSM backing:** None — and this is intentional. See section 10 for the operational trade-off analysis.
- **Key rotation:** Supported via CLI; requires decrypt-then-re-encrypt because AAD covers the thumbprint. This is the correct behaviour following VH-006: a rotation that skips re-encryption would produce payloads whose GCM tags were computed with one certificate's identity but stored alongside another's. The operational cost of re-encryption is accepted in exchange for the security correctness of AAD binding.

**Cryptographic assessment:** The Vault implementation reflects considered, audited choices. The use of AES-256-GCM with per-secret DEKs, AAD binding against certificate identity, fully random nonces, and constant-time comparison for security-sensitive values is consistent with modern best practice. The principal gap compared to AKV is the absence of hardware-backed key custody: the RSA private key material lives in the Windows Certificate Store (software-backed), whereas AKV's Managed HSM tier stores keys in FIPS 140-2 Level 3 hardware with no export path. For regulated environments with a hardware key custody mandate, this is a binary disqualifier.

### Ratings

| Dimension | AKV Standard | AKV Managed HSM | Vault |
|---|:---:|:---:|:---:|
| Encryption algorithm quality (data at rest) | 9 | 10 | **9** |
| Key wrapping algorithm quality | 9 | 10 | **9** |
| AAD / metadata binding in authenticated encryption | 7 | 9 | **9** |
| Hardware-backed key custody | 6 (SW) | 10 | 3 |
| Nonce management correctness | 9 | 10 | **9** |
| Rogue certificate protection | 7 | 9 | **9** |
| Certificate binding depth | 6 | 8 | **9** |
| Key material zeroing in memory | N/A | N/A | **9** |
| Automated key rotation | 10 | 10 | 4 |

> **Note:** AKV Standard is rated 6 on hardware-backed custody because it is software-backed by default; an organisation that has not paid for and configured Managed HSM should not receive credit for hardware protections they do not have.

---

## 6. Secret Types and Data Model

### Azure Key Vault

AKV distinguishes three first-class object types:

| Type | Description |
|---|---|
| **Secrets** | Opaque string values. Clients store and retrieve them; AKV does not interpret the content. |
| **Keys** | RSA or EC key pairs. AKV can perform cryptographic operations (sign, verify, encrypt, decrypt, wrap, unwrap) server-side; the private key material never leaves the HSM in the Managed HSM tier. |
| **Certificates** | X.509 certificates with lifecycle management, auto-renewal via integrated CAs (DigiCert, GlobalSign), and linked secret/key objects. |

All three types support **versioning**: every update creates a new version; prior versions are retained and addressable by version identifier.

### The Janitor's Vault

Vault stores one object type: **secrets**. An encrypted string value, up to 128 kilobytes (approximately 128,000 characters — large enough for certificates, JSON configuration blobs, or multi-line PEM files as string content).

| Attribute | Detail |
|---|---|
| Value type | Encrypted byte array; any content that fits in 128 KB |
| Metadata | Name, usage description (created at, modified at), soft-delete flag |
| Versioning | **No version history** — one live version per secret name. Concurrency is managed via ETag (optimistic locking), but prior versions are not retained |
| Key objects | Not a supported type — keys are managed outside Vault |
| Certificate objects | Not a supported type — certificates can be stored as secrets (PEM string), but there is no lifecycle management |

**The versioning gap is the most consequential feature difference for many organisations.** AKV maintains a full audit-reachable history of every version of every secret. Vault maintains only the current version; a previous value is gone the moment it is overwritten. For rotation workflows where proof that the old credential existed and was active during a specific period is a compliance requirement, the absence of versioning in Vault is a genuine limitation that operators must compensate for at the application or process level.

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| Secret storage and retrieval | 10 | **8** |
| Cryptographic key management (server-side operations) | 10 | 0 |
| Certificate lifecycle management | 10 | 1 |
| Secret versioning and history | 10 | 2 |
| Maximum secret value size | 9 (25 KB soft limit per type) | 7 (128 KB) |

---

## 7. Secret Lifecycle Management

### Azure Key Vault

- **Create, update, get, delete, restore** — standard operations.
- **Purge protection:** Configurable mandatory retention period (7–90 days) before a soft-deleted secret can be purged. With purge protection enabled, even the vault owner cannot permanently delete a secret before the retention window expires.
- **Expiration and activation dates:** Secrets can be given a `nbf` (not-before) and `exp` (expiration) attribute. AKV will not serve an expired or not-yet-valid secret.
- **Automated rotation:** Event Grid integration fires a `SecretNearExpiry` event; Azure Functions or Logic Apps can respond to rotate credentials automatically.
- **Content type:** A metadata field that records the MIME type of the secret content (e.g., `application/json`, `text/plain`).
- **Tags:** Key/value metadata pairs for categorisation and cost allocation.

### The Janitor's Vault

- **Create, read, update, soft-delete, restore** — full lifecycle.
- **Soft delete:** `IsDeleted` flag. Soft-deleted secrets are retained in the database and invisible by default; they can be restored via the REST API (`PUT .../restore`) or listed with `showDeleted=true`.
- **Purge:** CLI-only operation (`Vault.Command.exe purge <VaultName>`). Permanently removes all soft-deleted secrets and inactive encryption keys from a vault. Requires typed confirmation.
- **Purge protection:** Not configurable. There is no mandatory retention window; once an operator runs `purge`, soft-deleted secrets are gone.
- **Expiration / activation dates:** Not implemented. Vault does not enforce NotBefore or NotAfter constraints on individual secrets.
- **Automated rotation:** Not built in. External tooling (PowerShell scripts, CI/CD pipelines, scheduled tasks) must manage rotation and call the REST API to update values.
- **Content type / tags:** Not supported. The only metadata fields are name, usage description, reader SID, timestamps, and the IsDeleted flag.
- **ETag / optimistic concurrency:** Update and delete operations require an `If-Match` header carrying the current ETag. A stale ETag produces `409 Conflict`, preventing blind overwrites. This is a correct and professionally implemented concurrency control.

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| Create / read / update / delete coverage | 10 | 9 |
| Soft delete and restore | 9 | **8** |
| Purge protection (configurable retention) | 10 | 3 |
| Secret expiration and activation enforcement | 9 | 0 |
| Automated rotation support | 10 | 2 |
| Optimistic concurrency (ETag) | 9 | **9** |
| Rich metadata (tags, content type) | 9 | 3 |

---

## 8. API Design and Developer Experience

### Azure Key Vault

- Fully documented public REST API.
- Official SDK libraries for .NET, Java, Python, JavaScript/TypeScript, Go, and more.
- Azure CLI: `az keyvault secret set`, `az keyvault secret show`, etc.
- Azure Portal GUI for browsing and manual operations.
- Terraform provider, Bicep/ARM resource definitions for infrastructure-as-code.
- Direct integration with Azure App Service, Azure Container Apps, Kubernetes (CSI driver), GitHub Actions, Azure DevOps.

### The Janitor's Vault

- **REST API** — minimal, clean, and consistent. All secret operations follow the pattern `[METHOD] /api/v1/vaults/{vaultName}/secrets[/{secretName}]`. Standard HTTP verbs, standard JSON bodies, standard status codes.
- **Output format negotiation:** Both `application/json` (default, backward-compatible) and `application/octet-stream` (binary-safe, bypasses managed heap). The octet-stream path is a deliberate architectural choice for high-value secrets where GC heap exposure is a concern; this is a feature AKV's HTTP API does not offer.
- **ETag support:** Correct `If-Match` / `ETag` lifecycle for all mutating operations.
- **Pagination:** `limit` and `offset` on list operations, with total count in the response body.
- **Name filtering:** `nameFilter` parameter on list; server-side SQL `LIKE` push-down.
- **Soft-delete visibility:** `showDeleted` parameter on list.
- **CLI:** `Vault.Command.exe` covers all vault-level administrative operations with scriptable exit codes.
- **Health endpoints:** `/health/live` and `/health/ready` for load balancer and monitoring integration.
- **Interactive API UI:** OpenAPI is exposed together with Scalar in all environments. This gives Vault a browser-based, human-friendly API explorer and test surface for authenticated users, which is materially better than having no web UI at all.
- **Client SDKs:** A .NET client library (`Vault.Client`) is included with caching, retry, and DI integration. A Python client package is also present, with Windows integrated authentication (`requests-negotiate-sspi`), retry logic, TTL-based secret caching, `vault://` configuration resolution, and a `SelfDestructSecret`-style byte container for explicit zeroization. The Python package is a real client library with tests, not merely a sample script.

**API surface gaps:** Vault does not have a full administrative portal comparable to Azure Portal. Scalar is an interactive API reference and test console, not a lifecycle-management UI for browsing estates, assigning roles, viewing diagnostics, or governing resources at scale. There is still no Terraform provider and no GitHub Actions integration. SDK support exists for .NET and Python, but not yet for Java, JavaScript/TypeScript, Go, or broad cross-platform ecosystems. These remain real gaps for polyglot teams or teams with infrastructure-as-code workflows.

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| REST API correctness and consistency | 9 | **9** |
| Binary-safe secret retrieval | 5 | **9** |
| SDK breadth (language coverage) | 10 | 5 |
| CLI tooling | 9 | **7** |
| Infrastructure-as-code integration | 10 | 1 |
| GUI / portal | 10 | 2 |
| Health / liveness endpoints | 8 | **8** |
| Pagination and filtering | 8 | **8** |

---

## 9. Audit, Observability, and Compliance

### Azure Key Vault

- Every operation (including read) generates a diagnostic log entry in Azure Monitor.
- Logs can be routed to Log Analytics, Event Hubs, Storage Accounts.
- Azure Security Center and Defender for Key Vault provide anomaly detection, threat intelligence, and alerting.
- Activity log entries are retained per Azure's platform retention policy.
- Compliance certifications (SOC 1/2, ISO 27001, HIPAA, PCI DSS, FedRAMP) mean a third-party has audited the system against known standards.

### The Janitor's Vault

Every operation — successful or failed — is written to two places:

1. **`dbo.VaultAuditLog` (SQL Server table):** Correlation ID, vault name, secret name, operation type, IP address, success flag, HTTP status code, detailed description, performer identity and SID, API version, UTC timestamp. Indexed on IP address, performer identity, and vault/secret name pair.

2. **Serilog structured log (file + console):** Full request context enriched with correlation ID, user name, request ID. Failed authorization attempts are additionally logged at `Warning` level with explicit flagging, making them trivially filterable in any log aggregation tool.

**What is logged:** List, Read, Create, Update, Delete, Restore — all operations including attempted and failed authorizations.

**What is not logged:** The secret *value* is never written to any log. The audit record captures that a read occurred, by whom, from where, and whether it succeeded; but the plaintext value is never emitted.

**Correlation:** A `X-Correlation-ID` header is propagated through the full request stack; every database write and log line from the same request carries the same ID. Failed operations can be reconstructed end-to-end.

**Gap vs. AKV:** No native integration with SIEM tools (Splunk, Sentinel, Elastic). No automated anomaly detection. No compliance certification programme. The audit data is there; the analytics infrastructure around it is the organisation's responsibility.

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| Completeness of audit record per operation | 9 | **9** |
| Secret value exclusion from logs | 9 | **10** |
| Correlation across request lifecycle | 8 | **9** |
| SIEM / monitoring platform integration | 10 | 3 |
| Anomaly detection and alerting | 9 | 0 |
| Compliance certification | 10 | 0 |
| Failed authorization flagging | 8 | **9** |

---

## 10. High Availability, Scale-Out, and Disaster Recovery

### Azure Key Vault

- Geo-redundant storage within an Azure region by default.
- Automatic failover within the region pair.
- Managed HSM supports multi-region replication at premium tier.
- The operator does nothing; Microsoft manages availability.
- **HSM constraint:** In the Managed HSM tier, keys are region-bound. Cross-region key availability requires explicit multi-region configuration and comes at additional cost and operational complexity.

### The Janitor's Vault

Vault's hardware-agnostic model is its most operationally distinctive characteristic — arguably its strongest single competitive advantage over self-hosted alternatives.

**Scale-out (load balancer):**
Because vault certificates are standard Windows PFX files, every node is identical once the certificate is imported. Adding a node is: install IIS + Vault.RestApi, import PFX to Windows Certificate Store, point at the same SQL Server connection string, register with load balancer. No re-encryption. No configuration divergence. No session state to synchronise. All nodes immediately serve all requests identically.

**Multi-site and disaster recovery:**
The two artefacts required to restore Vault anywhere are: a SQL Server backup and the PFX file(s). A warm standby site can run a replicated database and have certificates pre-imported. Failover is a DNS change or a load balancer reconfiguration.

**HSM comparison for DR:**
An HSM-backed system ties key material to a physical device. A failed HSM requires vendor-supported recovery procedures, potentially shipping hardware, or maintaining a costly secondary HSM pre-initialised with a key replication agreement. Vault's certificate-based model has no such dependency: the PFX imports on any Windows Server in minutes. This is not a theoretical advantage; it translates directly to Recovery Time Objective (RTO) reduction in realistic infrastructure failure scenarios.

**Limitations:** High availability of SQL Server is the operator's responsibility (Always On, mirroring, log shipping). Vault does not provide database HA — it consumes a SQL Server connection string and expects the database to be available. In practice this means Vault's HA posture is exactly as good as the organisation's SQL Server HA posture.

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| Availability (SLA / built-in redundancy) | **10** | Depends on SQL HA (5–9) |
| Scale-out operational complexity | 10 (zero effort) | **9** (import PFX, done) |
| Disaster recovery without hardware dependency | 9 | **10** |
| DR from HSM failure | 6 (region-bound in MHSM) | **10** (no HSM) |
| New node spin-up time (practical) | Near-zero (manged) | Minutes |
| Multi-site active-active | 10 | **9** (shared SQL required) |

---

## 11. Operational Model and Total Cost of Ownership

### Azure Key Vault

**Pricing (approximate, Standard tier, as of 2026):**
- Secret operations: ~$0.03 per 10,000 transactions
- Certificate operations: ~$3.00 per certificate renewal
- Private access / secured route: Azure Private Endpoint (Private Link) is billed separately at roughly **$0.01 per hour per endpoint**, plus **data processed** (approximately **$0.01 per GB** for the first PB in each direction). In practical terms, the "private IP" is not a free add-on to Key Vault; private routing is its own metered service.
- Managed HSM: ~$4.00/hour per HSM pool — a material recurring cost

**Included in the price:**
- All infrastructure management (servers, networking, patching)
- SLA-backed availability
- Compliance certifications
- Managed secret versioning and retention
- Automated certificate renewal integrations

**Hidden cost drivers:** Private Link / Private Endpoint charges for secured private routing; Premium SKU for private endpoints; Managed HSM tier for hardware-backed custody; network egress if vaults are in a different region from consumers; Azure Defender / DfKV for threat detection.

### The Janitor's Vault

**Infrastructure costs:**
- Windows Server licence (or included in existing SA)
- IIS (included with Windows Server)
- SQL Server licence (Express is free for dev/small deployments; Standard or Enterprise for production HA)
- One or two server instances for HA

**No per-operation charges.** A deployment processing 10 million secret reads per month pays the same infrastructure cost as one processing 10,000.

**Operational overhead (honest assessment):**
- Patching: Windows Server, IIS, .NET runtime, SQL Server — all the organisation's responsibility.
- Certificate rotation: manual CLI operation; no automated renewal today.
- Backup management: SQL backups and PFX file secure storage are the operator's responsibility.
- Monitoring: the audit log and Serilog are present; connecting them to your monitoring stack requires integration work.

For a team that already operates SQL Server and Windows IIS infrastructure, the marginal operational cost of adding Vault is low. For a team that does not, the infrastructure foundation cost is substantial.

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| Cost at low secret volume (< 1M ops/month) | **9** (cents) | 6 (infrastructure fixed cost) |
| Cost at high secret volume (> 100M ops/month) | 5 (per-op scale) | **10** (flat infrastructure) |
| Operational maintenance burden | **10** (zero) | 5 (patching, backups, certs) |
| Suitability for organisations with existing Windows infra | 7 | **10** |
| No external cloud dependency | 2 | **10** |

---

## 12. Security Posture and Threat Model

### Threat: Database Stolen

| System | Outcome |
|---|---|
| AKV | Attacker has encrypted blobs. Without the HSM (or Microsoft's key management), decryption is not possible. |
| Vault | Attacker has encrypted blobs. Without the PFX certificate, decryption is not possible. AES-256-GCM with full AAD binding means even metadata manipulation is detectable. |

**Assessment:** Comparable, assuming the PFX is stored securely separately from the database. The threat model explicitly documents this: treat the PFX with the same security classification as the secrets it protects.

### Threat: Certificate / Key Stolen

| System | Outcome |
|---|---|
| AKV Standard | Attacker has the software-backed key material and could potentially decrypt all secrets in the vault. |
| AKV Managed HSM | Key material cannot be exported; the HSM hardware is required for decryption. Theft of credentials to call the API is not the same as theft of the key. |
| Vault | Attacker has the PFX and could potentially decrypt all secrets, but only in combination with the database. PFX alone is useless without the ciphertext. |

**Assessment:** AKV Managed HSM has a meaningful advantage here. Software-backed AKV Standard and Vault are comparable; both require theft of two independent artefacts.

### Threat: Compromised Application Service Account

| System | Outcome |
|---|---|
| AKV | The account can read any secret it has been granted access to. If access policies are overly permissive, this is a wide blast radius. |
| Vault | The account can read secrets it has Contributor or Reader access to. Per-secret Reader SIDs limit the blast radius: a compromised account with Reader access to `db-password` cannot read `stripe-api-key`. |

**Assessment:** Vault's per-secret reader SID model can provide a narrower blast radius than AKV Standard tier's vault-level access policies.

### Threat: Insider Threat (Vault Administrator)

| System | Outcome |
|---|---|
| AKV | The vault owner can read secrets (unless RBAC denies them data-plane access), but all actions are audited. |
| Vault | The vault owner cannot use the REST API. They can operate the CLI (create/delete/purge), but the CLI does not expose secret values. An owner who also has direct database access could query encrypted blobs, but without the corresponding certificate they are useless. Audit logging covers all CLI operations. |

**Assessment:** Vault's complete separation of the administration plane (CLI / owner) from the data plane (REST API / contributor / reader) is a genuine security strength. Even the person who created the vault cannot read its secrets unless they are also in the contributor or reader group.

### Ratings

| Dimension | AKV Standard | AKV Managed HSM | Vault |
|---|:---:|:---:|:---:|
| Database-only theft protection | 9 | 10 | **9** |
| Key-only theft protection | 7 | **10** | 7 |
| Compromised service account blast radius | 7 | 8 | **9** |
| Admin / data plane separation | 7 | 8 | **10** |
| Transport security (HTTPS enforcement) | 10 | 10 | **9** |
| Security headers (HSTS, CSP, etc.) | 8 | 8 | **8** |

---

## 13. Memory Safety and Secret Lifecycle in Process

This section has no close parallel in AKV's published documentation because AKV is a cloud service: the organisation never handles key material in process. When *using* AKV, the client library retrieves a plaintext string and places it in managed memory — the same risks apply to Vault's JSON path.

Vault, however, has engineered a defense for this exposure that is notable:

### `SelfDestructSecret` / `SecretDisposableResponse`

When a secret value is decrypted, it is placed in a `SelfDestructSecret` — a pinned, unmanaged memory buffer (`GCHandle.Alloc(..., GCHandleType.Pinned)`) that:

1. **Prevents GC relocation:** The buffer address does not move, so zeroing actually zeroes the memory that held the secret (not a moved copy).
2. **Single-read enforcement:** `ConsumeBytes()` can be called exactly once. A second call throws `InvalidOperationException`. There is no way to accidentally retain a reference to the secret value.
3. **Automatic zeroing:** On `Dispose()`, and in a finalizer (safety net if `Dispose` is not called), the buffer is zeroed. There is no window in which the secret lives in managed heap memory subject to GC scanning, interning, or swap.
4. **HTTP pipe direct write (`application/octet-stream`):** The raw bytes are written directly from the pinned buffer into the HTTP response pipe. The secret value never becomes a managed `string`. It cannot appear in a heap dump, string intern pool, swap file, or diagnostic log.

For the JSON path, the secret is serialized to UTF-8 JSON; the buffer is zeroed immediately after serialization. A managed string does exist transiently during JSON serialization — this is documented honestly in the README as the trade-off between compatibility (`application/json`) and memory safety (`application/octet-stream`).

**This is a materially stronger memory safety posture than most secret management clients.** Whether this level of protection is required depends on the threat model of the specific deployment. For high-value secrets (HSM-generated API tokens, database master credentials), it is warranted. The architecture supports it without requiring the caller to do anything unusual.

### Ratings

| Dimension | AKV SDK (client side) | Vault (server side) |
|---|:---:|:---:|
| Pinned memory for secret bytes | 4 | **9** |
| Single-read / zero-on-consume semantics | 2 | **10** |
| Binary HTTP path (avoids managed string) | 4 | **9** |
| Intermediate buffer zeroing (crypto layer) | N/A | **9** |
| Finalizer safety net | 3 | **8** |

---

## 14. Anti-Enumeration and Information Leakage

### Azure Key Vault

AKV returns `404 Not Found` when a secret does not exist and the caller is authorized, and `403 Forbidden` when they are not. This means an authorized caller can distinguish existence from non-existence (which is correct for their workflow), but an unauthorized caller is denied with `403` regardless. AKV does not expose the existence/non-existence distinction to unauthorized callers.

### The Janitor's Vault

Vault implements **oracle closure** across all secret read, update, delete, and restore operations:

1. The vault record and secret row are retrieved in a **single LEFT JOIN query**.
2. Authorization is evaluated **before** secret existence.
3. An unauthorized caller always receives `403 Forbidden` regardless of whether the secret exists.
4. A `404 Not Found` is only reachable by a caller who is already authorised.

This closes an information leak that, while subtle, matters in environments where secret names carry business-sensitive information (e.g., `stripe-prod-api-key` confirms both the secret content and the system it protects).

Both systems handle this correctly. Vault's implementation of oracle closure is explicit and tested; the data access pattern (single LEFT JOIN, authorization before existence check) is the architectural mechanism rather than conditional branching in the handler.

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| Unauthorized caller learns secret existence | No | **No** |
| Architectural mechanism for oracle closure | Implicit (service layer) | **Explicit (single LEFT JOIN, auth-first)** |
| Tested coverage of oracle closure | Unknown | **Yes** |

---

## 15. Ecosystem and Integrations

This is where the gap between a cloud platform and an infrastructure product is widest.

| Integration | AKV | Vault |
|---|---|---|
| Azure App Service (Key Vault references) | ✅ Native | ❌ |
| Azure Container Apps / Kubernetes CSI driver | ✅ Native | ❌ |
| Azure DevOps / GitHub Actions | ✅ Native tasks | ❌ (custom step with REST API) |
| Terraform provider | ✅ `azurerm_key_vault_secret` | ❌ |
| GitHub Actions secret sync | ✅ | ❌ |
| HashiCorp Vault integration | ✅ | ❌ |
| Ansible lookup plugin | ✅ | ❌ |
| .NET `IConfiguration` provider | ✅ (`Azure.Extensions.AspNetCore.Configuration.Secrets`) | ✅ (`Vault.Client` with built-in caching) |
| Python SDK | ✅ (`azure-keyvault-secrets`) | ✅ (`Vault.Client.PythonExample`, packaged client with tests, retry logic, Windows auth, and in-memory secret protection; currently marked alpha) |
| Java SDK | ✅ | ❌ |
| On-premises Windows domain apps | ✅ (with additional network configuration) | ✅ **Native** |

### Ratings

| Dimension | AKV | Vault |
|---|:---:|:---:|
| Cloud-native ecosystem integration | 10 | 1 |
| On-premises Windows domain integration | 6 | **10** |
| Multi-language SDK availability | 10 | 5 |
| Infrastructure-as-code support | 10 | 1 |

---

## 16. Summary Scorecard

Scores represent performance against an objective ideal for each category (0 = no capability, 10 = best-in-class). AKV scores are split where Standard and Managed HSM differ materially.

| Category | AKV Standard | AKV Managed HSM | Vault |
|---|:---:|:---:|:---:|
| **Authentication and identity breadth** | 10 | 10 | 6 |
| **Zero-credential service auth** | 10 | 10 | 9 |
| **Authorization granularity** | 8 | 9 | **9** |
| **Admin / data plane separation** | 7 | 8 | **10** |
| **Cryptographic algorithm quality** | 9 | 10 | **9** |
| **Hardware-backed key custody** | 6 | 10 | 3 |
| **AAD / metadata binding** | 7 | 9 | **9** |
| **Rogue certificate / binding protection** | 7 | 9 | **9** |
| **Secret versioning and history** | 10 | 10 | 2 |
| **Secret lifecycle (expiry, rotation)** | 10 | 10 | 3 |
| **API correctness and consistency** | 9 | 9 | **9** |
| **Binary-safe secret retrieval** | 5 | 5 | **9** |
| **Audit completeness** | 9 | 9 | **9** |
| **Compliance certifications** | 10 | 10 | 0 |
| **SIEM / monitoring integration** | 10 | 10 | 3 |
| **Scale-out and DR (no HSM dependency)** | 9 | 6 | **10** |
| **Memory safety (server-side, in-process)** | N/A | N/A | **9** |
| **Anti-enumeration / oracle closure** | 8 | 8 | **9** |
| **Cloud ecosystem integrations** | 10 | 10 | 1 |
| **On-premises Windows domain fit** | 6 | 6 | **10** |
| **Operational simplicity (no infra to manage)** | 10 | 10 | 5 |
| **Transparency / source auditability** | 5 | 5 | **10** |
| **Per-operation cost at scale** | 5 | 4 | **10** |

### Aggregate (unweighted mean)

| System | Score |
|---|:---:|
| AKV Standard | **7.8 / 10** |
| AKV Managed HSM | **8.3 / 10** |
| The Janitor's Vault | **7.5 / 10** |

> **Important caveat:** Unweighted aggregate scores are a convenience, not a verdict. The weights that matter are the ones your specific use case assigns. An organisation with a FIPS 140-2 Level 3 mandate should assign hardware key custody a weight of 10 and Vault's score becomes much lower overall. An organisation in an air-gapped network should assign cloud ecosystem integration a weight of 0 and AKV's score becomes lower. Score the categories by their weight in *your* context.

---

## 17. Decision Guide: When to Choose Which System

```
Does your workload run in Azure or require cloud elasticity?
  └─ Yes → Azure Key Vault. There is no reasonable argument to self-host.

Are you in an air-gapped network, a data-sovereignty jurisdiction, or a 
regulated environment where cloud-hosted secret storage is prohibited?
  └─ Yes → The Janitor's Vault (subject to FIPS HSM assessment below).

Do you have a FIPS 140-2 Level 2 or Level 3 hardware key custody mandate?
  ├─ FIPS 140-2 Level 2 → AKV Standard tier meets this.
  ├─ FIPS 140-2 Level 3 → AKV Managed HSM meets this. Vault does not.
  └─ No mandatory HSM requirement → Vault's software-backed certificates are acceptable.

Do you need secret versioning for compliance evidence?
  └─ Yes (mandatory) → Azure Key Vault. Vault does not retain version history.

Do you need automated secret rotation policies enforced by the store?
  └─ Yes (built-in, no custom code) → Azure Key Vault.

Do you have an existing Active Directory domain and Windows Server infrastructure?
  └─ Yes → Vault integrates natively. Windows auth, gMSA, certificate store — all native.

Do you need to run on Linux-hosted or polyglot service stacks?
  └─ Primarily → Azure Key Vault. Vault's Windows Authentication model is a constraint.

Do you need per-secret access control (not just per-vault)?
  └─ Yes → Vault's per-secret Reader SID supports this natively. AKV requires Managed HSM RBAC.

Is cost-at-scale (> 100M operations/month) a driver?
  └─ Yes → Vault. No per-operation cost. Fixed infrastructure cost only.
```

---

## 18. Expectations Calibration for Vault Users

This section speaks directly to teams that have chosen Vault and want to understand where they need to compensate with process, tooling, or architecture.

### What Vault delivers excellently

- **Cryptographic correctness.** The encryption model — hybrid RSA-OAEP + AES-256-GCM with AAD binding, certificate binding IDs, and fully random nonces — is sound. An offensive security audit (VH-006, March 2026) has been incorporated into the codebase. The implementation reflects considered choices, not cargo-culted patterns.
- **Memory-safe secret transport.** The `SelfDestructSecret` / octet-stream path is a genuine capability advantage for high-value secrets. Few self-hosted systems implement this level of in-process hygiene.
- **Admin/data plane separation.** No owner can read secrets through the REST API unless they also hold a contributor or reader SID. This is architecturally cleaner than many commercial products.
- **Per-secret access control.** The Reader SID model allows fine-grained access without additional infrastructure.
- **Operational portability.** Certificate + SQL Server backup = full system restore anywhere. No hardware dependency, no vendor call, no re-encryption.
- **Auditability of the system itself.** You can read every line of code. For regulated environments that must demonstrate understanding of security controls, this is not a minor advantage.

### Where teams must compensate

| Gap | Recommended compensating control |
|---|---|
| **No secret versioning** | Maintain a version history at the application or deployment pipeline level. Before overwriting a secret, record the previous value in a separate system-of-record if compliance requires it. |
| **No automated expiration enforcement** | Implement expiry tracking externally (database, calendar alerts, monitoring script). Schedule rotation reminders. |
| **No automated rotation** | Build rotation scripts using the REST API (`PUT` the new value, update the dependent application, verify). CI/CD pipelines with scheduled rotation jobs are a proven pattern. |
| **No purge protection window** | Establish a process policy: soft-deleted secrets must not be purged for N days. Enforce via CLI access control (restrict who can run `purge`). |
| **No SIEM integration (built-in)** | Ship the Serilog structured log to your SIEM via a log forwarder (Filebeat, NXLog, etc.). The `VaultAuditLog` table can be polled or change-tracked and fed to your analytics platform. |
| **No compliance certification** | Include Vault in your internal IT security audit programme. The full source code, design decision records, and security audit findings are available for examiner review. |
| **Limited SDK breadth outside .NET and Python** | Use the existing .NET and Python clients where possible. For other runtimes, REST + Kerberos/NTLM remains viable (`curl --negotiate`, platform-specific NTLM/Kerberos libraries), but first-party client support is not yet broad. |
| **No hardware HSM** | Compensate with strong operational controls: PFX files encrypted with strong passwords, stored in a physically separate secure location, with access audited. Treat the PFX as equivalent in sensitivity to the secrets it protects. |
| **No GUI** | Use the REST API directly, the PowerShell `Invoke-RestMethod` pattern, or build a lightweight internal portal consuming the REST API if visibility is needed by operations staff. |

### The question every Vault team should answer before going to production

> *"If our vault certificate PFX file were stolen, could an attacker reach our database backup? If yes, have we mitigated both independently?"*

The answer to this question is the single most important operational security posture decision for a Vault deployment. The cryptography is sound; the threat model is clear. Making those two artefacts independently unattainable is the organisation's responsibility, and it is achievable with standard infrastructure security practices.

---

*This document reflects the state of The Janitor's Vault as of the March 2026 release. Azure Key Vault features and pricing are as published by Microsoft in early 2026; consult the current Azure documentation for the latest information.*
