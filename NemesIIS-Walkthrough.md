# TryHackMe: NemesIIS (CVE-2026-142748)

**Room:** [NemesIIS - CVE-2026-142748](https://tryhackme.com/room/nemesiiscve2026142748)  
**Difficulty:** Medium  
**Tags:** `IIS`, `ASP.NET`, `RCE`, `CVE-2026-142748`, `Splunk`, `Detection`

---

## Overview

NemesIIS is a pre-authentication remote code execution vulnerability in classic ASP.NET on .NET Framework. Three logic flaws chain together:

1. **Legacy path handling** treats `...` as `..`, enabling traversal past the webroot
2. **Cookieless session rewrite** (`aspnet_filter.dll`) leaves a stale query pointer, smuggling traversal text into the path
3. **VB code generator** writes the attacker-controlled filename unescaped into `#ExternalSource("...")`, where a Unicode quote (`”`, U+201D) closes the string and injects VB code

The injected `Shared Sub New` executes **before** ASP.NET rejects the request, running as `w3wp.exe` (application pool identity).

**Affected:** .NET Framework 3.5 / 4.6.2–4.8.1 on Windows Server 2012–2025  
**Not affected:** ASP.NET Core / .NET 5+

---

## Task 2: Inside the ASP.NET Runtime Compilation Pipeline

Key takeaway: ASP.NET compiles `.aspx` pages on demand. If a page has no `Language` directive, it compiles as **VB.NET** by default. The compiler emits `#ExternalSource("filename", line)` directives for error mapping — and the filename comes from the request path.

**Visual:**

```
Request path → ASP.NET compiles page → vbc.exe runs → code executes
```

---

## Task 3: Fingerprinting the Target

The goal is to confirm three things: the host is running IIS, the app uses classic ASP.NET on .NET Framework (not Core), and the runtime version is in the affected range.

**HTTP headers** — an `X-AspNet-Version` response header indicates classic ASP.NET is in use and reveals the runtime version. A `Server` header (or its absence) gives a hint about IIS.

```bash
curl -I http://<target>
```

**Service scan** — confirm port 80 is open and identify the web server banner.

```bash
nmap -sV -p 80 <target>
```

What you are looking for: `X-AspNet-Version: 4.x`, an IIS `Server` banner, and a .NET Framework version that falls in the affected range.

---

## Task 4: Anatomy of NemesIIS

The three gadgets:

| Gadget | Flaw | Effect |
|---|---|---|
| A | Legacy path handling: `...` → `..` | Traversal outside webroot |
| B | `aspnet_filter.dll` stale `savedQuery` pointer | Query text smuggled into path |
| C | `VBCodeGenerator` unescaped filename | VB code injection via U+201D |

**Why it works:** The injected code runs in the type initializer (`Shared Sub New`) **before** the "leading .." exception is raised. The request fails, but the code already executed.

**The chain in one line:** path trick → query smuggled into filename → filename written unescaped into generated source → Unicode quote breaks out → VB code runs as `w3wp`.

---

## Task 5: Exploitation

The room provides an exploit script. Its interface is not reproduced here — run it with `--help` to see the available subcommands (typically a vulnerability check and a command-execution mode).

**What the exploit does at the protocol level:**

- Delivers a command through a request header, e.g. a header carrying `/c <command> > %TEMP%\o 2> %TEMP%\e`
- A second request reads the output file back into the response body
- The command runs as the IIS application pool identity (commonly `iis apppool\defaultapppool`)

**What to expect:** the check confirms whether the target is vulnerable and may return a machine name; command execution returns the output of the command, and `whoami` shows the app pool identity.

---

## Task 6: Detecting NemesIIS in Splunk

### Key detection signals

**IIS logs:**
- Very long URLs (>259 characters)
- Repeated `...` path segments
- Cookieless session token `/(X(A))/` followed by traversal
- Unicode quote `”` or line separator `U+2028` in path

**Sysmon / process events:**
- `w3wp.exe` spawning `vbc.exe` (VB compiler) — **strong signal**
- `w3wp.exe` spawning `cmd.exe`, `powershell.exe`, `whoami.exe`
- Output files in `%TEMP%` named `o` or `e`

**Correlation:** Unusual IIS request + `w3wp.exe` child process within minutes = likely successful exploitation.

### Splunk query (simplified)

```spl
index=sysmon EventCode=1 ParentImage="*\\w3wp.exe"
| eval proc=lower(mvindex(split(Image,"\\"),-1))
| where proc IN ("vbc.exe","cmd.exe","powershell.exe","whoami.exe")
| table _time, Computer, ParentImage, Image, CommandLine
```

The strongest single signal is `w3wp.exe` spawning `vbc.exe` — normal page compilation does not repeatedly invoke the compiler in a short window.

---

## Task 7: Mitigating NemesIIS

### Remediation steps

1. **Patch** — Install the December 2026 .NET Framework security update
2. **Reboot** — Restarting IIS or recycling app pools is **not sufficient**
3. **Hunt** — Check IIS logs and Sysmon for exploitation indicators
4. **Rotate machineKey** — If compromised, stolen ASP.NET machineKeys remain valid after patching

### Why patching alone isn't enough

Attackers steal **ASP.NET machineKey** (validation/decryption keys). These keys let them forge ViewState and other trusted data. **The keys survive patching.** If you suspect compromise, rotate machineKey and investigate further.

---

## Task 8: Conclusion

**Memory rhythm (repeat 3×):**

> Path trick → query smuggled into filename → filename written unescaped into source → Unicode quote breaks out → VB code runs as w3wp → machineKey theft means patch alone isn't enough.

---

## References

- [Searchlight Cyber — NemesIIS writeup](https://www.slcyber.io/research/nemesiis-writeup)
- [Microsoft MSRC — CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [TryHackMe — NemesIIS room](https://tryhackme.com/room/nemesiiscve2026142748)
