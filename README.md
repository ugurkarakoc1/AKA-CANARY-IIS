# AKA Canary // IIS

**CVE-2026-142748 — IIS + ASP.NET Framework Pre-Auth RCE PoC**

```
                ░█████╗░██╗░░██╗░█████╗░
                ██╔══██╗██║░██╔╝██╔══██╗
                ███████║█████═╝░███████║
                ██╔══██║██╔═██╗░██╔══██║
                ██║░░██║██║░╚██╗██║░░██║
                ╚═╝░░╚═╝╚═╝░░╚═╝╚═╝░░╚═╝
        ░█████╗░░█████╗░███╗░░██╗░█████╗░██████╗░██╗░░░██╗
        ██╔══██╗██╔══██╗████╗░██║██╔══██╗██╔══██╗╚██╗░██╔╝
        ██║░░╚═╝███████║██╔██╗██║███████║██████╔╝░╚████╔╝░
        ██║░░██╗██╔══██║██║╚████║██╔══██║██╔══██╗░░╚██╔╝░░
        ╚█████╔╝██║░░██║██║░╚███║██║░░██║██║░░██║░░░██║░░░
        ░╚════╝░╚═╝░░╚═╝╚═╝░░╚══╝╚═╝░░╚═╝╚═╝░░╚═╝░░░╚═╝░░░
           // IIS  •  CVE-2026-142748  •  Pre-Auth RCE
```

## Vulnerability

CVSS 9.8 — Pre-authenticated Remote Code Execution on Microsoft IIS running ASP.NET Framework (targetFramework < 4.6.2). Patched 2026-12-08.

### Exploit Chain

| Step | Gadget | Description |
|------|--------|-------------|
| 1 | Cookieless Session | `/(X(A))/` segment abuses ASP.NET URL parsing |
| 2 | Path Traversal | `...` treated as `..` by legacy .NET path handler |
| 3 | IsSuspiciousPhysicalPath Bypass | Physical path > 259 chars degrades to weak `\..` check only |
| 4 | VBCodeGenerator Injection | `#ExternalSource("path", 1)` doesn't escape filenames — U+201D closes the string |
| 5 | Static Constructor | `Shared Sub New` executes before ASP.NET throws "leading .." exception |

Target page: `WinSxS/aspnet_webadmin/default.aspx` (DCS-compressed, compiled as VB.NET)

## Usage

```bash
# Vulnerability check (safe — writes machine name only)
python nemesiis.py check -t https://target.com

# Command execution
python nemesiis.py exec -t https://target.com -c "whoami /all"

# Dry run (print request paths without sending)
python nemesiis.py check -t https://target.com --dry-run

# With custom WinSxS directory
python nemesiis.py check -t https://target.com --winsxs "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515"

# Through proxy (Burp Suite)
python nemesiis.py check -t https://target.com --proxy 127.0.0.1:8080

# Exchange OWA (deeper webroot)
python nemesiis.py check -t https://target.com --base-path /owa --dots 12
```

## Options

| Flag | Description |
|------|-------------|
| `-t`, `--target` | Target URL |
| `-c`, `--cmd` | Command to execute (exec mode) |
| `--base-path` | Application virtual directory (default: `/`) |
| `--winsxs` | WinSxS directory name (repeatable) |
| `--winsxs-file` | Custom WinSxS wordlist file |
| `--dots` | Number of `...` segments (default: 8) |
| `--max-segment` | Max URL segment length (default: 260) |
| `--proxy` | HTTP proxy host:port |
| `--timeout` | Request timeout in seconds |
| `--verify-tls` | Enable TLS certificate verification |
| `--verbose` | Show full response headers/body |
| `--dry-run` | Print paths without sending requests |

## How It Works

The exploit injects VB.NET code through the physical file path that ASP.NET writes into `#ExternalSource` pragmas during compilation. Unicode curly quotes (U+201C/U+201D) and LINE SEPARATOR (U+2028) are valid filename characters but serve as VB.NET string delimiters and line separators respectively.

The injected `Shared Sub New` (static constructor) runs during class initialization — before ASP.NET validates the path and throws its "leading .." security exception.

## Requirements

- Python 3.8+
- No external dependencies

## Disclaimer

**This tool is intended solely for authorized security testing with written permission from the system owner.**

Unauthorized use against any system is illegal and may violate computer crime laws including but not limited to CFAA (US), CMA (UK), TCK 243-244 (TR), and StGB §202a-c (DE).

All legal consequences arising from misuse are borne solely by the user. This tool is provided "as is" without any warranty.

By using this tool, you confirm that you have obtained proper authorization for your testing activities.

## License

MIT
