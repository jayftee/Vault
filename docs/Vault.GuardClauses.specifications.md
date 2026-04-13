# Vault.GuardClauses — Reverse-Engineered Specification

## 1. Purpose

`Vault.GuardClauses` is a reusable defensive-programming library used across Vault projects to enforce input preconditions and fail fast with clear exception semantics.

It follows the `Guard.Against.*` extension method style.

---

## 2. Core Design

### Entry Point
- `Guard` class exposes static singleton `Guard.Against`.
- `IGuardClause` marker interface enables fluent extension-method grouping.

### Extension Strategy
Validation methods are implemented as static extension methods on `IGuardClause` in partial `GuardClauseExtensions` classes.

Pattern:
- return validated value (for fluency),
- throw built-in or caller-provided exception creator,
- capture parameter names via `CallerArgumentExpression` when appropriate.

---

## 3. Validation Categories Implemented

All guard methods are extension methods on `IGuardClause`. The full set, grouped by source file:

| Extension file | Guard method(s) | Throws |
|---|---|---|
| `GuardAgainstNullExtensions` | `Null` | `ArgumentNullException` |
| `GuardAgainstEmptyOrWhiteSpaceExtensions` | `NullOrEmpty`, `NullOrWhiteSpace` | `ArgumentNullException` / `ArgumentException` |
| `GuardAgainstStringLengthExtensions` | `TooShort`, `TooLong` | `ArgumentException` |
| `GuardAgainstNegativeExtensions` | `Negative`, `NegativeOrZero` | `ArgumentException` |
| `GuardAgainstZeroExtensions` | `Zero` | `ArgumentException` |
| `GuardAgainstOutOfRangeExtensions` | `OutOfRange` | `ArgumentOutOfRangeException` |
| `GuardAgainstInvalidFormatExtensions` | `InvalidFormat` (regex) | `ArgumentException` |
| `GuardAgainstInvalidModelExtensions` | `InvalidModel<T>` (DataAnnotations) | `ArgumentNullException` / `ArgumentException` |
| `GuardAgainstInvalidOidExtensions` | `InvalidOid` (ASN.1 dotted-numeric) | `ArgumentNullException` / `ArgumentException` |
| `GuardAgainstRelativeOrBarePathExtensions` | `RelativeOrBarePath` (absolute + no `..`) | `ArgumentNullException` / `ArgumentException` |
| `GuardAgainstExpressionExtensions` | `InvalidInput` (sync predicate), `InvalidInputAsync` (async predicate) | `ArgumentException` |
| `GuardAgainstNotFoundExtensions` | `NotFound` | `NotFoundException` |

### Vault-specific guards

Three guards go beyond standard .NET argument validation and are tailored to Vault security requirements:

- **`InvalidOid`** (VH-008): Rejects any string that is not a valid ASN.1 dotted-numeric OID. Prevents misconfigured OID values (e.g. a human-readable EKU name) from silently matching non-Vault certificates.
- **`RelativeOrBarePath`** (VH-015): Requires a fully-qualified absolute path with no `..` traversal segments. Removes the process CWD from the trust surface for file operations such as PFX export/import.
- **`InvalidModel<T>`**: Runs DataAnnotations validation (`Validator.TryValidateObject`) on a model object and throws `ArgumentException` with concatenated validation messages if any constraint fails.

---

## 4. Exception Model

Default exception behavior uses common .NET argument exceptions:
- `ArgumentNullException` — null inputs.
- `ArgumentException` — malformed, too-short/long, invalid format, invalid model, OID, or path inputs.
- `ArgumentOutOfRangeException` — values outside an allowed numeric range.

Library-defined exception type in `Exceptions/`:
- `NotFoundException` — thrown by `Guard.Against.NotFound`; carries object type and key in the diagnostic message.

Callers may override any exception by passing an `exceptionCreator` delegate where supported.

`ValidatedNotNullAttribute` (in `Vault.GuardClauses` root namespace) — a `[AttributeUsage(AttributeTargets.Parameter)]` marker applied to parameters on methods that check for null and throw. Allows CA1062/IDE null-state analysis to treat the parameter as non-null after the guard returns.

---

## 5. Usage Contract

Typical usage pattern in calling code:

```csharp
// Null check
Guard.Against.Null(value, nameof(value));

// Null-or-whitespace check
Guard.Against.NullOrWhiteSpace(text, nameof(text));

// Predicate-based check
Guard.Against.InvalidInput(input, nameof(input), x => x > 0);

// DataAnnotations model validation
Guard.Against.InvalidModel(options, nameof(options));

// ASN.1 OID validation (Vault-specific)
Guard.Against.InvalidOid(oid, nameof(oid));

// Absolute path + no traversal (Vault-specific)
Guard.Against.RelativeOrBarePath(pfxPath, nameof(pfxPath));
```

This keeps constructor and method preconditions concise and consistent across services/repositories.

---

## 6. Integration Across Vault Solution

Observed usage in current solution includes:
- repository constructors validating dependencies,
- service constructors validating required collaborators,
- crypto and certificate services validating critical runtime inputs.

Benefits:
- consistent fail-fast behavior,
- reduced boilerplate null/empty checks,
- clearer developer intent at call sites.

---

## 7. Mermaid: Guard Clause Interaction

```mermaid
flowchart TD
    C[Caller Method] --> G[Guard.Against]
    G --> E1[Null / NullOrEmpty / NullOrWhiteSpace]
    G --> E2[StringLength / Negative / Zero / OutOfRange]
    G --> E3[InvalidFormat / InvalidInput / InvalidInputAsync]
    G --> E4[InvalidModel DataAnnotations]
    G --> E5[InvalidOid ASN.1 dotted-numeric]
    G --> E6[RelativeOrBarePath absolute + no ..]
    G --> E7[NotFound]

    E1 -->|valid| R[Return validated value]
    E2 -->|valid| R
    E3 -->|valid| R
    E4 -->|valid| R
    E5 -->|valid| R
    E6 -->|valid| R
    E7 -->|valid| R

    E1 -->|invalid| X1[ArgumentNullException / ArgumentException]
    E2 -->|invalid| X2[ArgumentException / ArgumentOutOfRangeException]
    E3 -->|invalid| X1
    E4 -->|invalid| X1
    E5 -->|invalid| X1
    E6 -->|invalid| X1
    E7 -->|invalid| X3[NotFoundException]
```

---

## 8. BA-Friendly Interpretation

For non-programming stakeholders, this library acts as a quality gate that prevents invalid requests from moving deeper into workflows. It helps ensure errors are detected early and consistently, reducing hidden data corruption risk.

---

## 9. Constraints and Considerations

- This project does not contain business policy; it enforces technical input correctness only.
- Exception text is developer-oriented; API-friendly error translation is expected in upper layers.
- Overuse in ultra-hot loops should be profiled, but normal service/repository usage is appropriate.

---

## 10. Evolution Opportunities

- `InvalidOid` and `RelativeOrBarePath` are already Vault-specific guards providing a pattern for future additions.
- Additional domain guards (e.g., thumbprint format, SID format) can be added following the same extension-method pattern if the same guard is needed in two or more projects.
- Standardize exception message style to align with API error contracts when mapped upward.
