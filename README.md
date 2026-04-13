# The Janitor's Vault: Self-Hosted Secret Management Platform

![Vault](docs/Janitor's%20Vault.jpg)

> Your organisation's own on-premises secret store, the same idea as Azure Key Vault, running entirely on your own infrastructure, with no proprietary hardware required.

---

## Table of Contents

1. [What is the Janitor's Vault?](#1-what-is-vault)
2. [How Does Vault Compare to Azure Key Vault?](#2-how-does-vault-compare-to-azure-key-vault)
3. [Core Concepts](#3-core-concepts)
   - [3.1 What Is a Vault?](#31-what-is-a-vault)
   - [3.2 What Is a Secret?](#32-what-is-a-secret)
   - [3.3 How Secrets Are Protected (Encryption Keys)](#33-how-secrets-are-protected-encryption-keys)
   - [3.4 Roles: Who Can Do What](#34-roles-who-can-do-what)
4. [How Vault is Secured](#4-how-vault-is-secured)
   - [4.1 Authentication: Your Windows Identity is Your Key](#41-authentication-your-windows-identity-is-your-key)
   - [4.2 Encryption at Rest](#42-encryption-at-rest)
   - [4.3 The Three-Tier Access Model](#43-the-three-tier-access-model)
   - [4.4 Anti-Enumeration: Unauthorized Callers Learn Nothing](#44-anti-enumeration-unauthorized-callers-learn-nothing)
   - [4.5 Audit Trail: Every Action is Logged](#45-audit-trail-every-action-is-logged)
   - [4.6 In-Transit Protection](#46-in-transit-protection)
   - [4.7 Portability, Scale-Out, and Disaster Recovery](#47-portability-scale-out-and-disaster-recovery)
5. [System Overview: Two Ways to Use Vault](#5-system-overview-two-ways-to-use-vault)
6. [REST API Reference](#6-rest-api-reference)
   - [6.1 Before You Start: Base URL and Naming Rules](#61-before-you-start-base-url-and-naming-rules)
   - [6.2 Authentication in API Calls](#62-authentication-in-api-calls)
   - [6.3 About ETags: Safe Concurrent Updates](#63-about-etags-safe-concurrent-updates)
   - [6.4 List Secrets](#64-list-secrets)
   - [6.5 Read a Secret](#65-read-a-secret)
   - [6.6 Create a Secret](#66-create-a-secret)
   - [6.7 Update a Secret](#67-update-a-secret)
   - [6.8 Delete a Secret](#68-delete-a-secret)
   - [6.9 Restore a Deleted Secret](#69-restore-a-deleted-secret)
   - [6.10 Health Check Endpoints](#610-health-check-endpoints)
7. [Command-Line Interface Reference](#7-command-line-interface-reference)
   - [7.1 Running the Tool](#71-running-the-tool)
   - [7.2 CLI Security Model: Owner Access Only](#72-cli-security-model-owner-access-only)
   - [7.3 create: Provision a New Vault](#73-create-provision-a-new-vault)
   - [7.4 list: See All Vaults](#74-list-see-all-vaults)
   - [7.5 update: Change Vault Settings](#75-update-change-vault-settings)
   - [7.6 purge: Clean Up Soft-Deleted Secrets](#76-purge-clean-up-soft-deleted-secrets)
   - [7.7 delete: Permanently Remove a Vault](#77-delete-permanently-remove-a-vault)
   - [7.8 testbench: Set Up a Load-Test Environment](#78-testbench-set-up-a-load-test-environment)
   - [7.9 Exit Codes for Scripting and Automation](#79-exit-codes-for-scripting-and-automation)
8. [Common Errors and What They Mean](#8-common-errors-and-what-they-mean)
9. [Further Reading: Technical Documentation](#9-further-reading-technical-documentation)
10. [Glossary](#10-glossary)

---

## 1. What is The Janitor's Vault?

The Janitor's Vault (hereafter referred to as "Vault"), is a **secret management platform** designed to run entirely within your organisation's own infrastructure. It gives your applications and services a secure, centralised place to store sensitive values (things like database passwords, API keys, connection strings, and cryptographic tokens) without ever storing them in source code, configuration files, or environment variables where they could be accidentally exposed.

The concept is directly inspired by **Microsoft Azure Key Vault**, which is Microsoft's cloud-based secret store. Vault brings that same idea on-premises: instead of keeping your secrets in a Microsoft-managed cloud, you keep them in a system you fully control, on hardware you own, inside your corporate network.

One of Vault's most important architectural principles is that it is **completely hardware-agnostic**. Unlike Azure Key Vault's optional Hardware Security Module (HSM) tier, which chains encryption operations to specific, expensive physical devices; Vault deliberately stores its encryption certificates in the standard Windows Certificate Store. This is a conscious design decision, not a limitation. It means:

- **Any standard Windows server** can run Vault. No specialised cryptographic hardware to procure, rack, or replace.
- **Scaling out is trivial.** Adding a second (or third) server behind a load balancer requires nothing more than exporting the vault certificates from the existing server and importing them into the Windows Certificate Store on each new node. The new node is immediately fully operational.
- **Disaster recovery is straightforward.** If a server fails or a data centre becomes unavailable, restoring Vault in a new location requires only two things: a restore of the SQL Server database and an import of the certificates into the replacement server's certificate store. There is no hardware appliance to ship or re-initialise.
- **Multi-site deployments are practical.** A secondary site can be kept warm with a replicated database and a copy of the certificates, ready to take over with no re-encryption of any existing secrets.

**Think of it like a high-security filing cabinet.** Each drawer (a *vault*) is locked with a unique encryption key kept in the Windows certificate store. Only the right people, identified by their Windows domain accounts, can open a drawer or look at what is inside. Every time anyone opens a drawer or puts something in it, a log entry is written. If something is removed, it can be recovered. Nothing is ever stored in plaintext.

### What problems does Vault solve?

| Problem | Without Vault | With Vault |
|---|---|---|
| Database password hardcoded in app config | Exposed in source control, config files, deployment scripts | Stored encrypted; only authorized service accounts can retrieve it |
| Sharing secrets between team members | Sent by email, Slack, sticky notes | Retrieved on demand with full access control |
| Rotating a password | Hunt through every config file in every environment | Change in one place; all apps pick up the new value |
| Knowing who accessed a secret | No record | Full audit trail: who, when, from which IP address |
| A developer accidentally seeing a production password | Very easy | Impossible: dev accounts have no access to production vaults |
| Migrating secrets to a new server or data centre | Complex: find all secrets, decrypt, re-encrypt, re-deploy | Export the vault certificate, import it on the new server, point at the restored database: done |

---

## 2. How Does Vault Compare to Azure Key Vault?

Both systems solve the same fundamental problem. The differences are about deployment model, feature breadth, and operational responsibility.

| Feature | Azure Key Vault | Vault (this system) |
|---|---|---|
| **Where it runs** | Microsoft Azure cloud | Your own on-premise servers / IIS |
| **Who manages the infrastructure** | Microsoft | Your IT / operations team |
| **Authentication** | Azure Active Directory (Entra ID), managed identities, service principals | Windows Authentication (Active Directory, Kerberos/NTLM) |
| **Secret types** | Secrets, Keys (RSA/EC), Certificates, Managed HSM | Secrets (encrypted string values) |
| **Encryption** | HSM or software-backed AES-256 | Hybrid RSA-OAEP-SHA256 + AES-256-GCM, certificates in Windows store |
| **Hardware Security Module (HSM)** | Optional: Managed HSM tier available, ties keys to dedicated hardware | **Not required: by design.** Certificates live in the Windows Certificate Store on any standard Windows server. |
| **Portability / Migration** | Migrating between Azure regions is managed by Microsoft; keys cannot leave the HSM | Export the vault certificate(s) as a PFX file; import on any Windows server. Vault is running in the new location immediately. |
| **Scale-out (load balancer)** | Handled automatically by Azure | Export vault certificate(s) from the first node; import on each additional node. All nodes are immediately equivalent. |
| **Disaster Recovery** | Azure handles region redundancy; HSM keys are region-bound | Restore the SQL Server database backup + import certificates into the replacement server. No hardware dependency. |
| **Access Policy Model** | RBAC (Azure roles) or legacy vault access policies | Owner / Contributor / Reader SIDs (Windows groups) |
| **Soft Delete and Purge Protection** | Built-in, configurable retention and purge protection | Soft delete with manual purge via CLI |
| **Versioning** | Full secret version history | ETag-based optimistic concurrency; single live version per secret |
| **Key rotation** | Automated rotation policies, key rotation at any time | Certificate-based; key rotation is a planned CLI operation |
| **Audit logging** | Azure Monitor, Diagnostic Logs | Structured Serilog logs + database audit table |
| **Network boundary** | HTTPS from anywhere (with auth) | HTTPS, intranet only, behind corporate load balancer |
| **Cost** | Pay-per-operation, Azure subscription required; HSM tier significantly more expensive | Infrastructure and IIS licence costs only; no per-operation charges |
| **Suitable for** | Cloud-native workloads, multi-cloud, SaaS | Intranet workloads, regulated environments, air-gapped networks, multi-site DR scenarios |
| **CLI tooling** | Azure CLI (`az keyvault ...`) | `Vault.Command.exe` |
| **REST API** | Full Azure Key Vault REST API | Vault REST API (secrets lifecycle) |

### When should you use each?

```mermaid
flowchart TD
    START([Where does your workload run?]) --> CLOUD{Cloud or<br/>hybrid?}
    CLOUD -- Azure / cloud-native --> AKV[Use Azure Key Vault<br/>Managed infrastructure<br/>deep Azure integration]
    CLOUD -- On-premises only --> PREM{Do you have an<br/>Active Directory domain?}
    PREM -- Yes --> VAULT[Use Vault<br/>No cloud dependency<br/>Windows auth native]
    PREM -- No --> EVAL[Evaluate options:<br/>Vault with local accounts<br/>or Azure Key Vault + VPN]
```

In short: if your applications run inside a corporate domain network and you cannot or do not want to send secret data through the cloud, Vault is the right choice. If your organisation also needs flexibility to move between servers, run multiple nodes, or recover from a data-centre failure quickly; Vault's hardware-agnostic design makes all of those scenarios straightforward to execute with standard IT operations skills and no specialist hardware.

> **A note on HSMs:** Hardware Security Modules are excellent tools in specific regulated contexts (PCI-DSS, FIPS 140-2 compliance mandates, etc.). Vault's choice of the Windows Certificate Store over an HSM is not a shortcut: it is a deliberate trade-off that prioritises **operational simplicity and portability** over hardware-bound key custody. For most on-premises enterprise deployments, this trade-off is exactly right.

---

## 3. Core Concepts

### 3.1 What Is a Vault?

A **vault** is a named, isolated container for secrets. Think of it as a separate locked room: each room has its own key, its own list of who is allowed in, and its own filing cabinet inside. Vaults are completely independent: a secret stored in one vault cannot be seen from another vault, even by the same person.

Vault names follow the same convention as Azure Key Vault names:
- Between 3 and 24 characters long.
- Letters, numbers, and hyphens only.
- Must start with a letter.
- Must end with a letter or number.
- No two hyphens in a row (`--` is not allowed).

Examples: `hr-secrets`, `payments-prod`, `webapp-dev3`

Each vault is typically owned by a team or a business function:

| Vault Name | Purpose |
|---|---|
| `hr-secrets` | HR system database credentials |
| `payments-prod` | Payment gateway API keys (production) |
| `payments-dev` | Payment gateway API keys (development/test) |
| `erp-integration` | Connection strings for ERP data feeds |

> **Important:** A vault is created and managed from the command line by an administrator. Applications and services access secrets through the REST API.

---

### 3.2 What Is a Secret?

A **secret** is a named, encrypted value stored inside a vault. It has:

- A **name**: a short label that identifies the secret (e.g., `db-password`, `api-key-stripe`).
- A **value**: the sensitive string you want to protect (e.g., the actual password or key).
- A **reader group**: the Windows **group** SID whose members are allowed to read this specific secret via the REST API. This field is mandatory: every secret must designate exactly one reader group. A contributor creating a secret for use only by the contributor team can supply the Contributor group SID itself; a secret intended for a specific restricted service team should supply that team's Active Directory group SID.
- Timestamps for when it was created and last changed.
- A **version token (ETag)** used to prevent two people overwriting each other's changes simultaneously.

Secret names follow similar rules to vault names:
- Between 1 and 127 characters.
- Letters, numbers, and hyphens only.
- Must start with a letter or number.
- Maximum secret value size is **128 kilobytes** (approximately 128,000 characters).

---

### 3.3 How Secrets Are Protected (Encryption Keys)

Every vault has a dedicated Windows certificate installed on the server. When a secret value is stored, it goes through a two-layer encryption process:

```mermaid
flowchart LR
    P[Your secret value<br/>e.g. MyP@ssw0rd!] --> AES[Encrypted with a random<br/>per-secret key using AES-256-GCM]
    AES --> DB[(Database<br/>Stores only ciphertext)]

    RandomKey[Random per-secret key<br/>generated at storage time] --> AES
    RandomKey --> RSA[Encrypted with the vault's<br/>RSA certificate public key]
    RSA --> DB

    DB --> DEC[To read the secret:<br/>1. Decrypt the per-secret key<br/>using the private certificate<br/>2. Decrypt the ciphertext<br/>using the recovered key]
```

**Why two layers?** The certificate is a heavy RSA key that would be slow to use directly for large values. The random per-secret key (DEK (Data Encryption Key)) is fast and unique to each secret. This is exactly the same hybrid approach Azure Key Vault uses.

The certificate for each vault lives in the **Windows Certificate Store** on the server, separate from the database. An attacker who steals only the database gets encrypted blobs that are useless without the certificate. An attacker who steals only the certificate gets no secret data. Both are required.

---

### 3.4 Roles: Who Can Do What

Every vault has exactly **three** role assignments, each represented by a Windows Active Directory **group** SID:

```mermaid
flowchart TD
    V[Vault<br/>e.g. hr-secrets] --> OWN[Owner Group SID<br/>Administrators<br/>Manage via CLI only]
    V --> CONT[Contributor Group SID<br/>Application service accounts<br/>Full read/write via REST API]
    V --> READ[Reader Group SID per secret<br/>Restricted team or service group<br/>Read one specific secret only]

    OWN -->|CLI operations| CLI[create · update · purge · delete]
    CONT -->|REST API operations| API[list · read · create · update · delete · restore]
    READ -->|REST API operations| RAPI[read their one secret only]
```

| Role | Assigned to | Can use REST API? | Can use CLI? | Permissions |
|---|---|---|---|---|
| **Owner** | Administrator group | **No** (denied by design) | **Yes** | Create vault, update settings, purge, delete |
| **Contributor** | Application service account group, team members who manage secrets | **Yes** | No | List, read, create, update, delete, restore all secrets |
| **Reader** | A specific Active Directory group whose members need access to one secret | **Yes** (members can read their designated secret only) | No | Read one designated secret |

> **Why can't Owners access the REST API?**
> This is a deliberate security boundary. Vault administration (creating vaults, rotating keys) is a privileged operation that should only happen from a console by an authorized administrator. Keeping these paths separate means a compromised application service account cannot be used to create or delete vaults.

---

## 4. How Vault is Secured

### 4.1 Authentication: Your Windows Identity is Your Key

Vault uses **Windows Authentication** (Kerberos/NTLM). This means:

- **You do not need a separate Vault username or password.** You authenticate using the same Windows domain account you use to log in to your computer.
- The IIS server where Vault is hosted performs the authentication handshake automatically. Your browser or application sends its Windows token; IIS verifies it with Active Directory.
- Anonymous access is disabled. There is no way to call any API endpoint without being a valid domain user.

For **applications and services** calling the REST API, this typically means configuring your HTTP client to use the machine's service account credentials (often called "Windows Integrated Authentication" or "UseDefaultCredentials" in .NET).

For **administrators** running the CLI tool, it means running `Vault.Command.exe` from a command prompt on a domain-joined machine where your account is a member of the vault's owner group.

---

### 4.2 Encryption at Rest

All secret values are encrypted using **AES-256-GCM** (the same cipher used by TLS 1.3 and Azure Key Vault). The encryption key is itself protected by the vault's RSA certificate. Neither the value nor the key is ever stored in readable form in the database.

An additional security binding ensures that even if someone extracts a ciphertext from one vault and copies it to another, decryption will fail: the encryption includes a cryptographic fingerprint of the specific vault certificate it was encrypted for.

**Hardware-agnostic by design:** Vault performs all cryptographic operations using the RSA private key material held inside the Windows Certificate Store, the same store used by IIS, Active Directory services, and countless other Windows platform components. No dedicated Hardware Security Module is required. This means the full encryption capability of Vault is available on any standard Windows server, with no special drivers, hardware licensing, or appliance provisioning.

---

### 4.3 The Two-Gate Access Model

Every vault carries three SIDs in the database: Owner, Contributor, and Reader. The REST API looks at two of them.

**Owner SID** identifies who is accountable for the vault itself — the person or team who created it, rotates its encryption certificate, and manages its lifecycle. That work happens entirely through the CLI. The REST API never consults the Owner SID. A vault owner who calls the REST API without any other entitlement receives the same `403 Forbidden` response as a completely unknown caller. The system draws no distinction between them, and that is by design: ownership does not confer data access.

**Contributor SID** and **Reader SID** are the two access gates the REST API does evaluate. Both accept either an individual user SID or a security group SID, so a single stored value can protect a secret accessible to one named person today and an entire team tomorrow.

```mermaid
flowchart TD
    REQ([REST API Request]) --> CONT{Is caller's SID or<br/>any group SID<br/>equal to Contributor SID?}
    CONT -- Yes --> FULL[Full Access<br/>list · read · write · delete · restore]
    CONT -- No --> READ{Is caller's SID or<br/>any group SID<br/>equal to this secret's Reader SID?}
    READ -- Yes --> RO[Read-Only Access<br/>this secret only]
    READ -- No --> DENY[403 Forbidden]
```

---

### 4.4 Anti-Enumeration: Unauthorized Callers Learn Nothing

A subtle but important security feature: if you are not authorized to access a vault, Vault will never tell you whether a particular secret exists or not. You will always receive `403 Forbidden`, even if the secret does not exist.

Without this protection, an attacker could probe for secret names: `403` would mean "secret exists but I can't read it", while `404` would mean "no such secret." Vault closes this information leak: unauthorized callers always see `403` with no additional information.

---

### 4.5 Audit Trail: Every Action is Logged

Every operation, whether it succeeds or fails, is written to a structured audit log. Each log entry records:

- Who performed the operation (Windows identity and SID)
- Which vault and which secret were involved
- What the operation was (read, create, update, delete, etc.)
- Whether it succeeded
- The HTTP status code
- The caller's IP address
- A correlation ID that links all log lines from the same request
- The precise UTC timestamp

Failed authorization attempts are additionally flagged at **Warning** level, making them easy to filter in your log monitoring tool.

---

### 4.6 In-Transit Protection and Output Format Control

All communication with the REST API travels over **HTTPS**. The server enforces:
- HTTPS redirect (HTTP requests are automatically redirected to HTTPS)
- `Strict-Transport-Security` (HSTS): browsers and clients remember to always use HTTPS for this host
- `Cache-Control: no-store` on all API responses: secret values are never cached by proxies or browsers
- `X-Frame-Options: DENY`: protects against clickjacking in browser-based tooling
- `X-Content-Type-Options: nosniff`: prevents MIME-type confusion attacks

#### Output Format Negotiation: Binary-Safe Secret Retrieval

When reading a secret via the REST API, Vault offers two response formats:

**`application/json` (default, backward compatible)**
```json
{
  "name": "db-password",
  "value": "MyP@ssw0rd!",
  "createdAt": "2025-03-01T14:32:00Z",
  "lastUpdatedAt": "2025-03-01T14:32:00Z",
  "eTag": "W/\"abc123\""
}
```

**`application/octet-stream` (binary-safe)**
```
[raw bytes of the secret value, no JSON wrapping]
```

**Why two formats?**

`application/json` offers broad compatibility—any language, any framework can parse JSON. However, it has a critical limitation: the JSON encoder must convert the secret bytes into a UTF-8 string. This materializes the secret as a **managed heap string**, vulnerable to three memory-hijacking attack vectors:

1. **String interning:** the CLR caches frequently-used strings in the intern pool, making copies difficult to control.
2. **GC heap scanning:** committed memory pages holding the string may be visible to other processes or forensic analysis.
3. **Swap files:** string values can spill into disk-backed virtual memory, making them recoverable even after the process terminates.

`application/octet-stream` bypasses these risks entirely. Vault writes the raw decrypted bytes directly from a **pinned, non-moving unmanaged buffer** into the HTTP response pipe, then immediately zeroizes the buffer. The secret value never touches the managed heap. This is exactly how Web browsers protect TLS session keys and memory-sensitive cryptographic material.

**For applications handling high-value secrets** (database credentials, cryptographic keys, API tokens), **the octet-stream format is the recommended approach.** It is the key architectural differentiator that sets Vault apart from other secret management platforms designed around JSON convenience rather than cryptographic rigor.

To request binary format:
```http
GET /api/v1/vaults/hr-secrets/secrets/db-password HTTP/1.1
Host: vault.internal.company.com
Accept: application/octet-stream
```

To request JSON (or accept either):
```http
GET /api/v1/vaults/hr-secrets/secrets/db-password HTTP/1.1
Host: vault.internal.company.com
Accept: application/json
```

### 4.7 Portability, Scale-Out, and Disaster Recovery

Vault's hardware-agnostic encryption model has significant operational consequences that set it apart from systems that bind encryption keys to physical hardware.

#### Running Multiple Nodes Behind a Load Balancer

Because vault certificates are plain Windows certificates (PFX files), adding a second server to share load is a standard IT task:

```mermaid
flowchart TD
    LB[Corporate Load Balancer] --> N1[Node 1<br/>Vault.RestApi<br/>Certificate imported]
    LB --> N2[Node 2<br/>Vault.RestApi<br/>Same certificate imported]
    LB --> N3[Node N...<br/>Add as many nodes<br/>as needed]
    N1 --> DB[(Shared SQL Server<br/>Database)]
    N2 --> DB
    N3 --> DB
```

**Steps to add a node:**
1. Install and configure IIS + Vault.RestApi on the new server.
2. Export the vault certificate(s) from an existing node as a PFX file (password-protected).
3. Import the PFX into the Windows Certificate Store on the new node.
4. Point the new node at the same SQL Server connection string.
5. Register the new node with the load balancer.

There is no re-encryption of any data. No secrets need to be touched. The new node is immediately identical to its peers.

#### Migrating to a New Data Centre

Moving Vault to entirely new hardware (whether a planned migration or an emergency failover) follows the same principle:

```mermaid
flowchart LR
    subgraph OLD["Current Data Centre"]
        S1[Vault Server]
        DB1[(SQL Server)]
    end

    subgraph NEW["New Data Centre"]
        S2[Replacement Server]
        DB2[(Restored SQL Server)]
    end

    S1 -->|1. Export vault certificates<br/>as PFX files| PFX[Certificate PFX files<br/>password-protected]
    DB1 -->|2. Backup database| BAK[SQL Server backup]
    BAK -->|3. Restore| DB2
    PFX -->|4. Import certificates| S2
    S2 --- DB2
    S2 -->|5. Vault is operational<br/>in new data centre| DONE([All secrets readable<br/>No re-encryption needed])
```

**The two artefacts you need to protect** (and the only two you need to restore Vault anywhere) are:

| Artefact | What it contains | How to back it up |
|---|---|---|
| SQL Server database | All encrypted secrets, vault metadata, audit logs | Standard SQL Server backup / Always On / log shipping |
| Vault certificate(s) | The RSA private keys that protect each vault's encryption keys | Export as PFX from Windows Certificate Store; store securely (e.g., encrypted file share, another secret manager, physical safe) |

> **Security note on certificate backups:** The PFX files must be protected with a strong password and stored securely. If a PFX is compromised together with the database backup, all secrets in that vault are exposed. Treat PFX files with the same security classification as the secrets they protect.

#### Comparison: Vault vs. HSM-Backed Systems in a DR Scenario

| Scenario | HSM-backed Key Vault | Vault |
|---|---|---|
| Primary server fails | Keys may be locked in the HSM; recovery requires HSM vendor support | Copy PFX to new server; operational in minutes |
| Entire data centre unavailable | HSM must be physically relocated or a secondary HSM pre-provisioned | Restore DB backup + import PFX on any Windows server |
| Scaling out to 5 nodes | May require HSM cluster licence, shared partitions, specialised configuration | Import same PFX on each node; done |
| New team member sets up a test environment | Cannot replicate HSM in a laptop/VM | Import PFX into a dev VM's certificate store; Vault runs locally |

---

## 5. System Overview: Two Ways to Use Vault

```mermaid
flowchart TD
    subgraph Users["Who uses Vault"]
        APP[Application / Service<br/>e.g. your payment processor,<br/>HR system, web app]
        OPS[Administrator / Operator<br/>IT team member managing<br/>vaults and access]
    end

    subgraph EntryPoints["Two Entry Points"]
        API[REST API<br/>Vault.RestApi<br/>HTTPS on intranet]
        CLI[Command Line<br/>Vault.Command.exe<br/>Run on server or admin workstation]
    end

    subgraph VaultPlatform["Vault Platform"]
        BIZ[Business Rules<br/>Access control · Validation · Auditing]
        CRYPTO[Encryption Engine<br/>Hybrid RSA + AES-256-GCM]
        DATA[(SQL Server Database<br/>Encrypted secrets · Audit log · Vault metadata)]
        CERTSTORE[(Windows Certificate Store<br/>Vault encryption certificates)]
    end

    APP -->|Windows Auth HTTPS| API
    OPS -->|Windows Auth HTTPS| API
    OPS -->|Domain account on server| CLI

    API --> BIZ
    CLI --> BIZ
    BIZ --> CRYPTO
    BIZ --> DATA
    CRYPTO --> CERTSTORE
```

**The REST API** is the day-to-day interface used by applications to read and write secrets. A background service can retrieve its database password on startup; a deployment pipeline can create a new secret when a key is rotated.

**The Command Line** is the administrative interface used by the team responsible for managing the vault infrastructure. Creating a new vault, granting access to a new team, and permanently removing old data are all CLI operations.

---

## 6. REST API Reference

### 6.1 Before You Start: Base URL and Naming Rules

All secret operations follow this URL pattern:

```
https://<your-vault-hostname>/<IIS-application-name>/api/v1/vaults/{vaultName}/secrets
```

Replace `<your-vault-hostname>` with the hostname your IT team has configured for the Vault service (for example, `vault.corp.example.com`).

Replace `<IIS-application-name>` with the IIS application folder name under which Vault.RestApi is deployed (for example, `vault` or `secrets-api`). If your IT team has deployed Vault at the IIS site root, omit this segment.

Replace `{vaultName}` with the name of the vault you want to work with (for example, `hr-secrets`).

**Vault naming rules:** 3–24 characters, letters/numbers/hyphens, starts with a letter, ends with a letter or number, no consecutive hyphens (`--`).

**Secret naming rules:** 1–127 characters, letters/numbers/hyphens, starts with a letter or number.

---

### 6.2 Authentication in API Calls

Every API call (except the health liveness probe) requires Windows Authentication. Your HTTP client must send your Windows credentials automatically.

| Client type | How to enable Windows Auth |
|---|---|
| `.NET HttpClient` | Set `UseDefaultCredentials = true` on the handler |
| `PowerShell Invoke-RestMethod` | Add `-UseDefaultCredentials` to the command |
| `curl` (on a domain-joined machine) | Add `--negotiate -u :` to the command |
| Web browser | Browsers on domain-joined machines do this automatically |
| Python `requests` | Use the `requests-negotiate-sspi` or `requests_ntlm` package |

---

### 6.3 About ETags: Safe Concurrent Updates

When you read or create a secret, the API response includes an `ETag` header. Think of this as a **version stamp**, a short string that uniquely identifies the current state of that secret.

```
ETag: W/"AAAAAAAAB9Q="
```

When you want to **update or delete** a secret, you must include the ETag you received in an `If-Match` header. This tells Vault: "I want to change the secret, but only if it hasn't changed since I last read it."

**Why does this matter?** Imagine two people read the same secret at the same time and both try to update it. Without ETags, one update silently overwrites the other. With ETags, the second update is rejected with a `409 Conflict` error; the person must re-read the secret, review the latest value, and try again.

```mermaid
sequenceDiagram
    participant A as Service A
    participant B as Service B
    participant V as Vault

    A->>V: GET secret "db-password"
    V-->>A: value="oldpass" ETag="W/\"AAA\""
    B->>V: GET secret "db-password"
    V-->>B: value="oldpass" ETag="W/\"AAA\""

    A->>V: PUT secret "db-password" If-Match: W/"AAA" value="newpass1"
    V-->>A: 200 OK   new ETag="W/\"BBB\""

    B->>V: PUT secret "db-password" If-Match: W/"AAA" value="newpass2"
    V-->>B: 409 Conflict - ETag mismatch, secret was changed by someone else
```

---

### 6.4 List Secrets

**What it does:** Returns the names and metadata of all secrets you are allowed to see in a vault. The actual secret *values* are not returned; this is an index, not a bulk export. A contributor sees all secrets in the vault. A reader sees only the one secret they have been granted access to.

**Method:** `GET`  
**URL:** `GET /api/v1/vaults/{vaultName}/secrets`  
**Authentication:** Required  
**Authorization:** Contributor or Reader

#### Query Parameters

| Parameter | Type | Default | What it does |
|---|---|---|---|
| `limit` | number | 50 | How many results to return per page. Maximum 500. |
| `offset` | number | 0 | How many results to skip (for paging through large lists). |
| `nameFilter` | text | _(none)_ | Only return secrets whose name contains this text. |
| `showDeleted` | true/false | false | Include soft-deleted secrets in the results. |

#### Sample Request

```
GET /api/v1/vaults/hr-secrets/secrets?limit=10&nameFilter=password
Host: vault.corp.example.com
Authorization: (Windows Authentication, handled automatically)
```

#### Sample Response: `200 OK`

```json
{
  "items": [
    {
      "name": "db-password",
      "createdAt": "2025-01-01T09:00:00Z",
      "lastUpdatedAt": "2025-11-15T14:22:00Z",
      "isDeleted": false
    },
    {
      "name": "ldap-service-password",
      "createdAt": "2025-03-10T11:00:00Z",
      "lastUpdatedAt": "2025-03-10T11:00:00Z",
      "isDeleted": false
    }
  ],
  "limit": 10,
  "offset": 0,
  "total": 2
}
```

**Paging example:** If `total` is 120 and `limit` is 50, make three calls with `offset=0`, `offset=50`, and `offset=100` to retrieve all results.

#### What Can Go Wrong

| Response | Meaning |
|---|---|
| `403 Forbidden` | You are not a contributor or reader for this vault |
| `404 Not Found` | The vault name does not exist |
| `400 Bad Request` | `limit` is less than 1, or `offset` is negative |

---

### 6.5 Read a Secret

**What it does:** Retrieves the decrypted value of a single named secret. This is the most security-sensitive operation: the encrypted value is decrypted on the server and transmitted to you over HTTPS. The server never stores the decrypted value in memory longer than the time it takes to write it to the HTTPS response.

**Method:** `GET`  
**URL:** `GET /api/v1/vaults/{vaultName}/secrets/{name}`  
**Authentication:** Required  
**Authorization:** Contributor, or a Reader whose SID matches this secret's designated reader

#### Sample Request

```
GET /api/v1/vaults/hr-secrets/secrets/db-password
Host: vault.corp.example.com
Authorization: (Windows Authentication, handled automatically)
```

#### Sample Response: `200 OK`

```json
{
  "name": "db-password",
  "value": "MyVerySecureP@ssw0rd!",
  "createdAt": "2025-01-01T09:00:00Z",
  "lastUpdatedAt": "2025-11-15T14:22:00Z"
}
```

The response also includes an `ETag` HTTP header:

```
ETag: W/"AAAAAAAAB9Q="
```

Keep this value if you plan to update the secret later.

#### Security Note: How the Value is Protected

The decrypted secret value flows directly from the server's encryption engine into the HTTPS response stream without ever being converted into a regular text string in the server's memory. This design (mitigating what security researchers call CWE-316) means the plaintext cannot be captured in a server memory dump or a crash report. Once the response is sent, the memory holding the decrypted bytes is immediately erased.

#### What Can Go Wrong

| Response | Meaning |
|---|---|
| `403 Forbidden` | You are not a contributor, and your identity does not match this secret's reader SID |
| `404 Not Found` | The vault does not exist, or the secret does not exist and you are authorized (if you are NOT authorized, you receive `403` to prevent secret-name discovery) |

---

### 6.6 Create a Secret

**What it does:** Stores a new encrypted secret in the vault. The value is encrypted on the server before it is saved to the database. The operation returns a `Location` URL and an `ETag` you should keep for future updates.

**Method:** `POST`  
**URL:** `POST /api/v1/vaults/{vaultName}/secrets`  
**Authentication:** Required  
**Authorization:** Contributor only

#### Request Body

```json
{
  "name": "stripe-api-key",
  "value": "sk_live_AbCdEfGh1234...",
  "readerGroup": "S-1-5-21-1234567890-0987654321-111111111-500"
}
```

| Field | Required | Description |
|---|---|---|
| `name` | Yes | The name for this secret. Must be unique within the vault. |
| `value` | Yes | The secret value to encrypt and store. Max 128 KB. |
| `readerGroup` | **Yes** | The Windows **group** SID whose members are authorized to read this secret. Must be a valid, resolvable Active Directory group SID. Supply the Contributor group SID if no separate restricted reader group is needed. |

**What is a Windows SID?** A Security Identifier is the unique identifier Windows uses for every user and group in Active Directory. It looks like `S-1-5-21-...`. Ask your IT team for the SID of the group or user you want to grant reader access to.

#### Sample Request

```
POST /api/v1/vaults/hr-secrets/secrets
Host: vault.corp.example.com
Content-Type: application/json
Authorization: (Windows Authentication, handled automatically)

{
  "name": "db-password",
  "value": "MyVerySecureP@ssw0rd!",
  "readerGroup": "S-1-5-21-3623811015-3361044348-30300820-5001"
}
```

#### Sample Response: `201 Created`

```
Location: /api/v1/vaults/hr-secrets/secrets/db-password
ETag: W/"AAAAAAAAAB0="
```

```json
{
  "name": "db-password",
  "createdAt": "2026-03-15T09:00:00Z",
  "lastUpdatedAt": "2026-03-15T09:00:00Z"
}
```

Save the `ETag` value; you will need it to update or delete this secret later.

#### What Can Go Wrong

| Response | Meaning |
|---|---|
| `400 Bad Request` | Name is missing, value is empty, name format is invalid, or value exceeds 128 KB |
| `403 Forbidden` | You are not a contributor |
| `404 Not Found` | The vault does not exist |
| `409 Conflict` | A secret with this name already exists in the vault (and is not deleted) |

---

### 6.7 Update a Secret

**What it does:** Changes the value and/or the reader group of an existing secret. You must supply the current `ETag` from your last read of the secret (see [section 6.3](#63-about-etags-safe-concurrent-updates)). The old ciphertext is replaced with a new encryption of the new value; the previous value is not recoverable from Vault after this operation.

**Method:** `PUT`  
**URL:** `PUT /api/v1/vaults/{vaultName}/secrets/{name}`  
**Authentication:** Required  
**Authorization:** Contributor only  
**Required header:** `If-Match: W/"<your-etag>"`

#### Request Body

```json
{
  "value": "MyNewSecureP@ssw0rd!",
  "readerGroup": null
}
```

| Field | Required | Description |
|---|---|---|
| `value` | No* | New secret value. Omit or set to `null` to leave the value unchanged. |
| `readerGroup` | No* | New reader SID. Omit or set to `null` to leave unchanged. |

\* At least one of `value` or `readerGroup` must be provided.

#### Sample Request

```
PUT /api/v1/vaults/hr-secrets/secrets/db-password
Host: vault.corp.example.com
Content-Type: application/json
If-Match: W/"AAAAAAAAAB0="
Authorization: (Windows Authentication, handled automatically)

{
  "value": "MyNewSecureP@ssw0rd!"
}
```

#### Sample Response: `200 OK`

```
ETag: W/"AAAAAAAAAB1="
```

```json
{
  "name": "db-password",
  "lastUpdatedAt": "2026-03-15T10:15:00Z"
}
```

The response includes a new `ETag`. Use this new value for any subsequent update or delete.

#### What Can Go Wrong

| Response | Meaning |
|---|---|
| `400 Bad Request` | `If-Match` header missing or malformed, both fields are null, or value exceeds 128 KB |
| `403 Forbidden` | You are not a contributor |
| `404 Not Found` | The vault or secret does not exist |
| `409 Conflict` | The ETag does not match: the secret was changed by someone else since you last read it; re-read and try again |

---

### 6.8 Delete a Secret

**What it does:** Marks a secret as deleted. The secret is **not permanently removed**; it remains in the database with an `isDeleted` flag set to `true`. It will no longer appear in normal list results, and it cannot be read. However, it can be restored (see [section 6.9](#69-restore-a-deleted-secret)) if the deletion was a mistake. Permanent removal requires a CLI `purge` operation by an administrator.

**Method:** `DELETE`  
**URL:** `DELETE /api/v1/vaults/{vaultName}/secrets/{name}`  
**Authentication:** Required  
**Authorization:** Contributor only  
**Required header:** `If-Match: W/"<your-etag>"`

#### Sample Request

```
DELETE /api/v1/vaults/hr-secrets/secrets/db-password
Host: vault.corp.example.com
If-Match: W/"AAAAAAAAAB1="
Authorization: (Windows Authentication, handled automatically)
```

#### Sample Response: `204 No Content`

No body is returned. A `204` means the secret was successfully marked as deleted.

#### What Can Go Wrong

| Response | Meaning |
|---|---|
| `400 Bad Request` | `If-Match` header missing or malformed |
| `403 Forbidden` | You are not a contributor |
| `404 Not Found` | The vault or secret does not exist |
| `409 Conflict` | ETag mismatch: the secret was modified since you last read it |

#### The Delete Lifecycle

```mermaid
flowchart LR
    A[Secret exists<br/>isDeleted = false] -->|DELETE request| B[Secret soft-deleted<br/>isDeleted = true]
    B -->|RESTORE request| A
    B -->|CLI purge command<br/>by Owner| C[Permanently removed<br/>from database]
```

---

### 6.9 Restore a Deleted Secret

**What it does:** Reverses a soft-delete, making a previously deleted secret active again. Only secrets that have been soft-deleted (but not yet purged) can be restored.

**Method:** `POST`  
**URL:** `POST /api/v1/vaults/{vaultName}/secrets/{name}/restore`  
**Authentication:** Required  
**Authorization:** Contributor only  
**No request body or special headers required.**

#### Sample Request

```
POST /api/v1/vaults/hr-secrets/secrets/db-password/restore
Host: vault.corp.example.com
Authorization: (Windows Authentication, handled automatically)
```

#### Sample Response: `200 OK`

```json
{
  "name": "db-password",
  "lastUpdatedAt": "2026-03-15T11:00:00Z"
}
```

#### What Can Go Wrong

| Response | Meaning |
|---|---|
| `403 Forbidden` | You are not a contributor |
| `404 Not Found` | The vault does not exist, or the secret does not exist in a deleted state |

---

### 6.10 Health Check Endpoints

Vault exposes three health check endpoints that your infrastructure team can use for monitoring, load balancer checks, and operational dashboards.

---

#### Liveness: Is the Process Running?

**Method:** `GET`  
**URL:** `GET /api/v1/health/live`  
**Authentication:** Not required  
**Purpose:** Confirms that the Vault process is up and responding. Used by load balancers and container orchestrators to detect crashes.

**Sample request:**
```
GET /api/v1/health/live
Host: vault.corp.example.com
```

**Response: always `200 OK` (empty body).**  
If the process has crashed, the connection will be refused instead.

---

#### Readiness: Can It Serve Traffic?

**Method:** `GET`  
**URL:** `GET /api/v1/health/ready`  
**Authentication:** Not required  
**Purpose:** Confirms that Vault can reach its SQL Server database. Returns `200` if the database is reachable, `503` if not. Used to hold traffic during database maintenance or startup delays.

**Sample request:**
```
GET /api/v1/health/ready
Host: vault.corp.example.com
```

**Response: `200 OK` (database reachable) or `503 Service Unavailable` (database unreachable).**

---

#### Operational Status: Full System Health

**Method:** `GET`  
**URL:** `GET /api/v1/health/status`  
**Authentication:** Required (any authenticated Windows user)  
**Purpose:** Returns a detailed operational snapshot including performance counters, the audit log queue depth, database state, and how long the service has been running. Useful for operations teams monitoring the platform.

**Sample request:**
```
GET /api/v1/health/status
Host: vault.corp.example.com
Authorization: (Windows Authentication, handled automatically)
```

**Sample Response: `200 OK`:**

```json
{
  "status": "Healthy",
  "startedAtUtc": "2026-03-15T08:00:00Z",
  "uptimeSeconds": 14400,
  "database": {
    "online": true
  },
  "auditQueue": {
    "depth": 3,
    "capacity": 1000,
    "dropped": 0,
    "flushFailures": 0,
    "failoverFiles": 0,
    "oldestFailoverFileUtc": null
  },
  "operations": {
    "reads": 1423,
    "lists": 312,
    "creates": 47,
    "updates": 19,
    "deletes": 5,
    "restores": 1
  }
}
```

**Status meanings:**

| Status | Meaning |
|---|---|
| `"Healthy"` | Database is online; audit log is draining normally |
| `"Degraded"` | Database is online but the audit drain service has fallen behind and left failover files on disk. Operations continue but requires attention. |
| `"Unhealthy"` | Database is offline. The endpoint returns `503`. No secret operations can succeed. |

---

## 7. Command-Line Interface Reference

### 7.1 Running the Tool

The CLI tool is a Windows executable called `Vault.Command.exe` that is located on the same host as the REST API. It is run from a command prompt or PowerShell window:

```
Vault.Command.exe [action] [options]
```

For built-in help:
```
Vault.Command.exe --help
```

All actions are designed to be run interactively (prompting for confirmation where destructive) or non-interactively from scripts (relying on exit codes rather than output parsing).

---

### 7.2 CLI Security Model: Owner Access Only

The CLI operates at the **vault administration level**. Each command that affects a specific vault requires the caller to be a member of that vault's **Owner SID** (Active Directory group). The tool checks this at runtime using your current Windows login, the same account you are logged in as when you open the command prompt.

```mermaid
flowchart TD
    TOOL[Vault.Command.exe called by operator] --> WINID[Reads current Windows identity<br/>e.g. CORP\\john.smith]
    WINID --> OWNERCHK{Is this account<br/>a member of the<br/>vault's Owner group?}
    OWNERCHK -- Yes --> PROCEED[Proceed with operation]
    OWNERCHK -- No --> DENY[Exit code 4: Authorization Error<br/>No changes made]
```

> **Practical note:** Run the CLI tool from an administrator command prompt using a domain account that belongs to the relevant vault's owner group. In many organisations this means using `runas` or logging into a designated admin jump box.

All CLI operations are also written to the audit log, just like REST API calls.

---

### 7.3 create: Provision a New Vault

**What it does:** Creates a brand-new vault with its own encryption certificate, database records, and access control configuration. This is the starting point for any new project or team that wants to use Vault to store secrets.

#### Prerequisites

Before running `create`, the operator must have both of the following in place:

1. **Windows Certificate Store write access**: the operator's account must have local administrator rights on the server so that the generated encryption certificate can be installed into the Windows Certificate Store.
2. **SQL Server table privileges**: the operator's account (or the service account used by `Vault.Command.exe`) must have been granted CRUD privileges (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) on the SQL Server tables that house vault and secret information.

Neither prerequisite is validated by the tool itself; a missing privilege will result in an `Unexpected Error` (exit code `1`) with details in the log file.

**Behind the scenes, `create`:**
1. Validates all supplied arguments and normalises the SIDs through Active Directory.
2. Checks that no vault with the same name already exists.
3. Generates a new encryption certificate.
4. Creates the vault and its initial key record in the database in a single transaction.
5. Installs the certificate into the Windows Certificate Store **after** the database transaction completes successfully. (This ordering means a partial failure cannot leave an orphaned certificate.)
6. Writes an audit event.

#### Syntax

```
Vault.Command.exe create --VaultName <name> --VaultUsage <description> --OwnerSID <SID> --ContributorSID <SID>
```

#### Arguments

| Argument | Required | Description |
|---|---|---|
| `--VaultName` | Yes | The vault name. Must follow naming rules (3–24 chars, letters/numbers/hyphens). |
| `--VaultUsage` | Yes | A short description of what this vault is for. Max 256 characters. |
| `--OwnerSID` | Yes | The Windows SID of the group that will administer this vault via CLI. |
| `--ContributorSID` | Yes | The Windows SID of the group that will read/write secrets via the REST API. |

#### Sample Call

```
Vault.Command.exe create `
  --VaultName hr-secrets `
  --VaultUsage "Secrets for the HR platform and its integrations" `
  --OwnerSID S-1-5-21-3623811015-3361044348-30300820-1013 `
  --ContributorSID S-1-5-21-3623811015-3361044348-30300820-2048
```

#### What to Expect

The tool prints a summary to the console and exits with code `0` (success). If a vault named `hr-secrets` already exists, it exits with code `6` (Conflict).

#### What Can Go Wrong

| Exit Code | Meaning |
|---|---|
| 2 | Validation Error: an argument is missing, malformed, or the vault name violates naming rules |
| 6 | Conflict: a vault with this name already exists |
| 1 | Unexpected Error: check the log file |

---

### 7.4 list: See All Vaults

**What it does:** Prints a list of all existing vaults to the console. There are no arguments. This is a read-only operation; it does not require owner group membership and can be run by any domain user with access to the tool.

#### Syntax

```
Vault.Command.exe list
```

#### Sample Output

```
ID                                   Name            Usage
------------------------------------ --------------- ------------------------------------------
3f1a2b4c-0001-0000-0000-000000000001 hr-secrets      Secrets for the HR platform
8d9e7f6a-0002-0000-0000-000000000002 payments-prod   Production payment gateway credentials
2c3d4e5f-0003-0000-0000-000000000003 payments-dev    Development payment gateway credentials
```

#### What Can Go Wrong

If no vaults exist, the tool prints an empty table and exits with code `0` (Success). This is not an error.

---

### 7.5 update: Change Vault Settings

**What it does:** Updates the description or the contributor group of an existing vault. This is useful when a team is reorganised and their Active Directory group changes, or when the vault's purpose description needs updating.

> **Important:** `update` does not rotate the encryption certificate or change the Owner group. Certificate rotation and ownership transfer are planned for a future release.

#### Syntax

```
Vault.Command.exe update --VaultName <name> [--VaultUsage <description>] [--ContributorSID <SID>]
```

At least one of `--VaultUsage` or `--ContributorSID` must be provided.

#### Arguments

| Argument | Required | Description |
|---|---|---|
| `--VaultName` | Yes | The name of the vault to update. |
| `--VaultUsage` | No* | New description. |
| `--ContributorSID` | No* | New contributor group SID. |

\* At least one must be supplied.

#### Sample Call: Reassigning the Contributor Group

```
Vault.Command.exe update `
  --VaultName hr-secrets `
  --ContributorSID S-1-5-21-3623811015-3361044348-30300820-3000
```

#### Security Check

The caller must be a member of the vault's current **Owner SID**. If not, the tool exits with code `4` (Authorization Error).

#### What Can Go Wrong

| Exit Code | Meaning |
|---|---|
| 2 | Validation Error: argument missing or malformed |
| 3 | Not Found: vault name does not exist |
| 4 | Authorization Error: you are not in the Owner group |

---

### 7.6 purge: Clean Up Soft-Deleted Secrets

**What it does:** Permanently removes all soft-deleted secrets and inactive encryption keys from a vault. This is a housekeeping operation; after secrets have been soft-deleted via the API and confirmed as no longer needed, `purge` physically removes them from the database to reclaim space and keep the vault clean.

> **Warning:** `purge` is irreversible. Once purged, a deleted secret cannot be restored.

The tool will ask you to type `yes` to confirm before making any changes.

#### Syntax

```
Vault.Command.exe purge <VaultName>
```

Note: unlike `create` and `update`, the vault name here is passed directly without `--VaultName`.

#### Sample Call

```
Vault.Command.exe purge hr-secrets
```

#### Sample Interaction

```
You are about to purge all soft-deleted secrets and inactive keys from vault 'hr-secrets'.
This action is irreversible. Type 'yes' to confirm: yes

Purge complete. 3 secrets and 1 inactive key removed.
```

If you type anything other than `yes`, the tool exits with code `5` (Cancelled) and makes no changes.

#### Security Check

Caller must be a member of the vault's **Owner SID**.

#### What Can Go Wrong

| Exit Code | Meaning |
|---|---|
| 3 | Not Found: vault name does not exist |
| 4 | Authorization Error: you are not in the Owner group |
| 5 | Cancelled: you did not confirm |

---

### 7.7 delete: Permanently Remove a Vault

**What it does:** Completely and irreversibly deletes a vault and everything in it: all secrets (active and deleted), all encryption keys, and the vault record itself. This is the nuclear option, typically used when a project is decommissioned.

> **Warning:** This action is permanent and cannot be undone. All encrypted secrets are destroyed along with their keys.

The tool requires typed confirmation (`yes`) before proceeding.

#### Syntax

```
Vault.Command.exe delete <VaultName>
```

#### Sample Call

```
Vault.Command.exe delete old-project-vault
```

#### Sample Interaction

```
You are about to permanently delete vault 'old-project-vault' and ALL its contents.
This action is irreversible. Type 'yes' to confirm: yes

Vault 'old-project-vault' deleted successfully.
```

#### Security Check

Caller must be a member of the vault's **Owner SID**.

#### What Can Go Wrong

| Exit Code | Meaning |
|---|---|
| 3 | Not Found: vault name does not exist |
| 4 | Authorization Error: you are not in the Owner group |
| 5 | Cancelled: you did not confirm |

---

### 7.8 testbench: Set Up a Load-Test Environment

**What it does:** Creates a vault pre-loaded with 100 encrypted test secrets (`bench-secret-001` through `bench-secret-100`). This is a utility for performance testing and benchmarking; it is **not intended for use in production environments** and generates real certificates and database records.

The `testbench` action also requires a three `--****SID` arguments so that the load-test tool can be configured to authenticate as a reader and simulate realistic secret-fetch patterns.

#### Syntax

```
Vault.Command.exe testbench --VaultName <name> --OwnerSID <SID> --ContributorSID <SID> --ReaderSID <SID>
```

#### Arguments

| Argument | Required | Description |
|---|---|---|
| `--VaultName` | Yes | Name of the test vault to create. |
| `--OwnerSID` | Yes | Owner group SID. |
| `--ContributorSID` | Yes | Contributor group SID (used to create the 100 secrets). |
| `--ReaderSID` | Yes | Reader SID: passed to each secret as the designated reader |

#### Sample Call

```
Vault.Command.exe testbench `
  --VaultName bench-test-vault `
  --OwnerSID S-1-5-21-3623811015-3361044348-30300820-1013 `
  --ContributorSID S-1-5-21-3623811015-3361044348-30300820-2048 `
  --ReaderSID S-1-5-21-3623811015-3361044348-30300820-5001
```

#### After Use

When load testing is complete, clean up the testbench vault with `purge` followed by `delete`, or just `delete` to immediately remove everything.

#### What Can Go Wrong

| Exit Code | Meaning |
|---|---|
| 2 | Validation Error: argument missing or malformed |
| 6 | Conflict: a vault with this name already exists |

---

### 7.9 Exit Codes for Scripting and Automation

The CLI is designed to be used in automated pipelines (CI/CD, PowerShell scripts, deployment runbooks). All operations return a predictable integer exit code that scripts can check.

| Exit Code | Name | Meaning |
|---|---|---|
| `0` | Success | The operation completed without errors |
| `1` | UnexpectedError | An unhandled exception occurred; check the log file |
| `2` | ValidationError | An argument was missing, malformed, or the vault name violated naming rules |
| `3` | NotFound | The named vault does not exist |
| `4` | AuthorizationError | The current Windows account is not in the vault's Owner group |
| `5` | Cancelled | The user did not type `yes` at the confirmation prompt |
| `6` | Conflict | The vault already exists (on `create` or `testbench`) |

**PowerShell example: checking the exit code:**

```powershell
Vault.Command.exe create --VaultName my-new-vault --VaultUsage "My app" --OwnerSID $ownerSid --ContributorSID $contribSid

if ($LASTEXITCODE -eq 0) {
    Write-Host "Vault created successfully."
} elseif ($LASTEXITCODE -eq 6) {
    Write-Host "Vault already exists; skipping."
} else {
    Write-Error "Vault creation failed with code $LASTEXITCODE."
    exit $LASTEXITCODE
}
```

---

## 8. Common Errors and What They Mean

### REST API Errors

All REST API errors return a JSON body. The `error` field is always present; `details` gives more information when available.

```json
{
  "error": "Secret not found.",
  "details": "No secret named 'db-passowrd' exists in vault 'hr-secrets'."
}
```

| HTTP Status | Error code in body | Typical cause and what to do |
|---|---|---|
| `400 Bad Request` | _(varies)_ | Something in your request is invalid; check the `details` field. Commonly: missing name or value, value over 128 KB, missing `If-Match` header, or `limit`/`offset` out of range. |
| `401 Unauthorized` | _(auth failed)_ | Your Windows credentials were not accepted. Make sure the client is configured for Windows Integrated Authentication on a domain-joined machine. |
| `403 Forbidden` | `authorization.forbidden` | Your Windows account does not match the vault's Contributor SID and does not match the Reader SID on this secret. Ensure your account or a group you belong to is recorded as the Contributor or the relevant secret's Reader. |
| `404 Not Found` | `vault.not_found` | The vault name in the URL does not exist or has been deleted. |
| `404 Not Found` | `secret.not_found` | The secret does not exist, or you are authorized but the secret has been soft-deleted. |
| `409 Conflict` | `secret.duplicate` | You tried to create a secret with a name that already exists in the vault. |
| `409 Conflict` | `concurrency.etag_mismatch` | Your `If-Match` ETag is stale: someone else updated the secret after you read it. Re-read the secret, get the new ETag, and try again. |
| `500 Internal Server Error` | _(with correlationId)_ | Something unexpected went wrong on the server. Give the `correlationId` value from the response to your IT team; it will let them find the exact error in the logs. |
| `503 Service Unavailable` | _(health endpoint only)_ | Vault cannot reach its database. Contact IT operations. |

---

### CLI Errors

The CLI exits with a non-zero code (see [section 7.9](#79-exit-codes-for-scripting-and-automation)) and prints an explanatory message to the console. For detailed diagnostics, check the log file located at `Logs/vault.command.log` in the application directory.

---

## 9. Further Reading: Technical Documentation

The `docs/` folder at the root of the repository contains the full set of technical documentation for Vault. The files listed below are intended for developers, architects, and contributors who need to understand the internal design and behaviour of the platform in detail.

| Document | Contents |
|---|---|
| [Vault.specifications.md](docs/Vault.specifications.md) | Top-level system specification: architecture overview, project structure, component responsibilities, audit sink design, glossary, and requirements traceability. |
| [Vault.RestApi.specifications.md](docs/Vault.RestApi.specifications.md) | REST API technical specification: HTTP pipeline, middleware stack, route definitions, request/response contracts, security headers, and endpoint-by-endpoint detail. |
| [Vault.RestApi.functional_specifications.md](docs/Vault.RestApi.functional_specifications.md) | Functional specification for the REST API layer: CQRS pipeline behaviour, access control logic, handler flow diagrams, self-destruct plaintext lifecycle, and audit pipeline. |
| [Vault.Core.specifications.md](docs/Vault.Core.specifications.md) | Specification for the Vault.Core business logic library: service contracts, CQRS command and query definitions, authorisation service design, and domain model. |
| [Vault.Crypto.specifications.md](docs/Vault.Crypto.specifications.md) | Specification for the Vault.Crypto encryption library: hybrid RSA + AES-256-GCM scheme, key derivation, certificate handling, and SelfDestructPlaintext memory safety design. |
| [Vault.Crypto.design_decisions.md](docs/Vault.Crypto.design_decisions.md) | Design decision log for Vault.Crypto: rationale behind algorithm choices, key size decisions, GCM nonce strategy, and memory-pinning approach. |
| [Vault.Data.specifications.md](docs/Vault.Data.specifications.md) | Specification for the Vault.Data persistence library: repository interfaces, SQL Server schema, Dapper usage patterns, connection string configuration, and transaction boundaries. |
| [Vault.Command.specifications.md](docs/Vault.Command.specifications.md) | Specification for the Vault.Command CLI tool: startup pipeline, command dispatch, argument parsing, SID resolution, and exit code contract. |
| [Vault.Command.action_list.md](docs/Vault.Command.action_list.md) | Reference list of all CLI actions with their arguments, validation rules, and expected outcomes. |
| [Vault.Common.specifications.md](docs/Vault.Common.specifications.md) | Specification for the Vault.Common shared library: correlation infrastructure, audit telemetry, email notification service, and DI registration helpers. |
| [Vault.GuardClauses.specifications.md](docs/Vault.GuardClauses.specifications.md) | Specification for the Vault.GuardClauses validation library: guard clause extensions, supported validation rules, and usage patterns. |
| [Vault.BenchTest.specifications.md](docs/Vault.BenchTest.specifications.md) | Specification for the Vault.BenchTest performance benchmarking project: benchmark scenarios, BenchmarkDotNet configuration, and how to interpret results. |
| [dependency_injection_design.md](docs/dependency_injection_design.md) | Cross-cutting DI design document: how each project registers its services, extension method conventions, composition root responsibilities, and lifetime choices. |

---

## 10. Glossary

| Term | Definition |
|---|---|
| **AES-256-GCM** | A symmetric encryption algorithm using a 256-bit key. The same cipher used by TLS 1.3. "GCM" means the cipher also detects if the data has been tampered with (authenticated encryption). |
| **Active Directory (AD)** | Microsoft's directory service that manages user accounts and groups in a Windows domain. Vault uses AD for all authentication and authorization decisions. |
| **Audit Log** | A tamper-evident record of every operation performed in Vault: who did it, what they did, when, and whether it succeeded. |
| **Azure Key Vault** | Microsoft's cloud-based secret and key management service. Vault is a self-hosted equivalent designed for on-premises corporate networks. |
| **Certificate** | A digital document containing a public/private key pair. Each vault has its own certificate, stored in the Windows Certificate Store, used to protect the encryption keys for that vault's secrets. |
| **Contributor** | A Windows group whose members can list, read, create, update, delete, and restore secrets in a vault via the REST API. |
| **Ciphertext** | The result of encrypting data: a scrambled form that is meaningless without the decryption key. |
| **DEK (Data Encryption Key)** | A randomly-generated symmetric key used to encrypt one secret value. The DEK is itself encrypted using the vault's RSA certificate. |
| **ETag** | A version token returned on every create, read, and update response. Must be supplied as the `If-Match` header on update and delete requests to prevent accidental overwrites. |
| **HTTPS** | Encrypted HTTP communication using TLS. All Vault API traffic is HTTPS only. |
| **If-Match** | An HTTP request header containing the ETag of the version you last read. Used to ensure you are updating or deleting the version you intended. |
| **IIS** | Internet Information Services: the Microsoft web server that hosts the Vault REST API. |
| **Kerberos / NTLM** | Windows authentication protocols. Kerberos is preferred on domain-joined machines; NTLM is a fallback. Both are handled transparently by IIS. |
| **Owner** | A Windows group whose members administer a vault via the CLI. Owners are explicitly denied access to the REST API. |
| **Plaintext** | The original, unencrypted data: in Vault's case, the actual secret value before encryption. |
| **Reader** | A per-secret access grant: a specific Windows SID that is allowed to read one particular secret, without being a full Contributor. |
| **REST API** | A web service interface that communicates using standard HTTP methods (GET, POST, PUT, DELETE). Vault's REST API is the primary way applications access secrets. |
| **RSA** | An asymmetric encryption algorithm. In Vault, RSA (4096-bit or 2048-bit) is used to encrypt each secret's DEK using the vault certificate's public key. Only the server holding the private key can decrypt it. |
| **Secret** | A named, encrypted key-value pair stored inside a vault. The value is always stored encrypted. |
| **SID (Security Identifier)** | A unique identifier for a Windows user or group, in the form `S-1-5-21-...`. Vault access policies are defined using SIDs rather than usernames so they remain stable even if accounts are renamed. |
| **Soft Delete** | Marking a secret as deleted (`isDeleted = true`) without physically removing it from the database. The secret can be restored. Permanent removal requires a `purge` command. |
| **TLS** | Transport Layer Security: the cryptographic protocol that powers HTTPS. Ensures all data in transit between client and server is encrypted and cannot be intercepted or modified. |
| **Vault** | A named container for secrets. Each vault has its own encryption certificate, its own Owner/Contributor access policy, and its own isolated collection of secrets. |
| **Windows Authentication** | An authentication mechanism that uses your existing Windows login session, leveraging Active Directory. No separate username or password is needed for Vault. |
| **X-Correlation-ID** | An HTTP header that Vault reads from incoming requests (or generates automatically). It is echoed back in the response and included in every log line for the request, making it easy to trace a single operation across server logs. |

---

*Documentation generated March 15, 2026; reflects Janitor's Vault v1.0.*
