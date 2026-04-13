# Executive One-Pager: The Janitor's Vault vs. Azure Key Vault

**Audience:** CIO, CISO, CTO, Architecture Review Board, Delivery Leadership  
**Date:** March 2026  
**Purpose:** Support a clear, decision-ready platform choice for enterprise secret management

---

## Executive Decision Statement

Azure Key Vault and The Janitor's Vault are both credible secret-management solutions, but they optimize for different operating realities.

- Choose **Azure Key Vault** when cloud-native integration, managed operations, compliance certifications, and feature breadth are strategic priorities.
- Choose **The Janitor's Vault** when you need on-premises control, Active Directory-native authentication, strong cryptographic handling, and low variable cost at very high transaction volume.

This is not a "better vs worse" decision in absolute terms. It is a **fit-for-context** decision.

---

## What Leaders Need to Know in 60 Seconds

### Where Azure Key Vault is stronger

- Managed platform with Microsoft-operated availability and lifecycle management
- Broad ecosystem integrations (Azure services, CI/CD, IaC, multi-language SDKs)
- Compliance posture backed by external certifications
- Secret versioning, expiration/activation semantics, and stronger built-in automation
- Optional hardware-backed key custody (Managed HSM)

### Where The Janitor's Vault is stronger

- Fully self-hosted in your own infrastructure boundary
- Native Windows/AD security model and SID-based authorization
- Explicit admin/data-plane separation (owner does not get REST data access by default)
- Strong memory-safety pattern for secret handling (`SelfDestructSecret` design)
- Operational portability: restore with SQL backup + certificate material, no HSM dependency
- Predictable economics at scale (no per-operation billing)

---

## Strategic Fit Matrix

| Strategic Priority | Better Fit |
|---|---|
| Cloud-first, multi-service Azure estate | Azure Key Vault |
| Air-gapped or cloud-restricted environments | The Janitor's Vault |
| Heavy governance and external certification requirements | Azure Key Vault |
| Deep AD/Kerberos intranet operational model | The Janitor's Vault |
| Need for secret version history and automated rotation controls | Azure Key Vault |
| Very high read volume with cost predictability focus | The Janitor's Vault |
| Hardware key custody mandate (HSM) | Azure Key Vault Managed HSM |

---

## Decision-Grade Scoring (0-10)

| Domain | Azure Key Vault | The Janitor's Vault |
|---|:---:|:---:|
| Feature breadth and ecosystem depth | **10** | 5 |
| On-premises sovereignty and infrastructure control | 3 | **10** |
| Authentication and identity flexibility | **10** | 6 |
| Authorization precision for secret-level access | 8 | **9** |
| Cryptographic rigor (software-backed scenarios) | **9** | **9** |
| Hardware-backed key custody options | **10** | 3 |
| Operational simplicity (managed service) | **10** | 5 |
| Disaster recovery portability without hardware lock-in | 8 | **10** |
| Cost predictability at very high transaction volume | 5 | **10** |
| Compliance certification readiness | **10** | 2 |

> Interpretation: Azure wins on managed platform breadth and governance ecosystem. Vault wins on controlled-hosting realities, selective access design, and economics at scale.

---

## Risk Notes for Executive Oversight

### If selecting Azure Key Vault

Primary risk is often **cost and dependency concentration**, not technical capability.

- Metered operation costs can become material at very high throughput
- Private connectivity and premium options add recurring cost layers
- Operational dependence shifts to cloud contract/SLA posture

### If selecting The Janitor's Vault

Primary risk is **operational responsibility**, not cryptographic weakness.

- Your teams own patching, backup rigor, monitoring, and incident readiness
- No external compliance certification transfer by default
- Feature gaps (versioning, automation, broad SDK coverage) require compensating controls

---

## Recommended Leadership Position

Use the following policy stance in governance conversations:

- "We will choose Azure Key Vault where cloud integration, certification inheritance, and managed operations are the dominant value drivers."
- "We will choose The Janitor's Vault where legal, operational, or economic constraints require self-hosted control and where compensating controls can be formally enforced."

This allows a principled dual-track standard rather than a one-size-fits-all mandate.

---

## 90-Day Action Plan (If Selecting The Janitor's Vault)

1. Establish compensating controls for versioning, rotation process, and purge governance.
2. Formalize certificate backup and segregation controls (DB backup and certificate material must remain independently protected).
3. Integrate audit output with enterprise monitoring/SIEM workflows.
4. Define a production support runbook (patching, restore drills, rotation cadence, break-glass model).
5. Conduct one recovery exercise and one unauthorized-access tabletop before broad rollout.

---

## Final Recommendation

For a cloud-native enterprise platform baseline, **Azure Key Vault remains the default strategic recommendation**.

For controlled on-premises domains with strict data-boundary needs and mature operations teams, **The Janitor's Vault is a defensible and credible platform choice**, provided the organization explicitly funds the operational controls that a managed cloud service would otherwise supply.

---

**Companion detailed analysis:** See [VAULT_VS_AZURE_KEY_VAULT.md](VAULT_VS_AZURE_KEY_VAULT.md) for full scoring rationale and technical evidence.
