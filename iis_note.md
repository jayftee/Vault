# IIS HTTP.sys Header Size — 400 Request Too Long

## Issue

Users with large Active Directory group memberships receive an IIS-generated
**HTTP 400 Bad Request — The size of the request headers is too long** when
accessing any page on the Vault API server (`c-goa-apm-13224`), including the
Scalar documentation UI (`/vault/scalar/v1`).

### Root cause

Windows integrated authentication (NTLM/Kerberos) encodes the user's group
memberships inside the `Authorization` request header. A user with many AD
groups produces a token that can reach 30–50 KB or more. HTTP.sys — the
Windows kernel-mode HTTP listener that sits in front of IIS — enforces
hard limits on individual header field size and total header block size. When
those limits are breached, HTTP.sys rejects the request and returns the 400
**before the request ever reaches IIS or the ASP.NET Core application**.
This is why nothing appears in the IIS W3C access logs or the application
logs for the failing requests.

The relevant HTTP.sys registry values were absent on this server, meaning
the defaults were in effect:

| Registry value   | Default  | Effect                                      |
|------------------|----------|---------------------------------------------|
| `MaxFieldLength`  | 16 384 B | Maximum size of a single HTTP header field  |
| `MaxRequestBytes` | 16 384 B | Maximum combined size of all request headers |

16 KB is insufficient for large Kerberos tokens.

---

## Fix

Increase both limits to 64 KB on the server and restart HTTP.sys. This is a
pure infrastructure change — no application code is affected.

> **Must be run as Administrator on `c-goa-apm-13224`.**

```powershell
# Raise HTTP.sys header limits to 64 KB
$params = "HKLM:\System\CurrentControlSet\Services\HTTP\Parameters"
Set-ItemProperty -Path $params -Name MaxFieldLength  -Value 65536 -Type DWord
Set-ItemProperty -Path $params -Name MaxRequestBytes -Value 65536 -Type DWord

# Verify the values were written
Get-ItemProperty -Path $params | Select-Object MaxFieldLength, MaxRequestBytes

# Restart HTTP.sys — this briefly stops ALL IIS sites on the machine
net stop http /y
net start w3svc
```

After the restart, verify by opening the Scalar page as the affected user.
The 400 should be gone. If further users encounter the same issue with even
larger tokens, the values can be raised up to a maximum of 65 535 B per
Microsoft documentation, or up to 16 MB with extended configuration.

---

## References

- [KB820129 — HTTP.sys registry settings for Windows](https://support.microsoft.com/kb/820129)
- [Microsoft docs — MaxFieldLength and MaxRequestBytes](https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/health-diagnostic-performance/http-bad-request-response-kerberos)
