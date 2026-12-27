"""Shared data model for the static analyzer: vulnerability classes and findings.

Kept framework- and language-agnostic so the PHP and Python analyzers emit the
same ``Finding`` records and the dashboard/CLI can render them uniformly.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Optional


# Canonical vulnerability classes. Besides CWE / severity / title / desc, each
# carries the three remediation panels the dashboard and PDF report render:
#   impact   -> business impact ("what you'd lose")
#   fix      -> ordered remediation steps ("how to close it")
#   owner    -> the team that usually owns the fix
#   exposure -> what an attacker reaches: Data / Accounts / Systems
# "How it got in" is composed per finding from its own source -> sink path.
VULN_INFO = {
    "sqli": {
        "cwe": "CWE-89", "severity": "high", "title": "SQL Injection",
        "owasp_2021": "A03", "owasp_2025": "A05",
        "desc": "User input reaches a SQL query without parameterization or escaping.",
        "owner": "Backend / data access", "exposure": ["Data", "Accounts", "Systems"],
        "impact": "An attacker can read or modify the whole database — user records, "
                  "password hashes, orders — bypass authentication, and in some setups "
                  "run commands on the database host. This is a direct data-breach path.",
        "fix": [
            "Use parameterized queries / prepared statements; never concatenate input into SQL.",
            "With an ORM or query builder, pass values as bound parameters, not raw fragments.",
            "Validate and type-cast identifiers (e.g. integer ids) before use.",
            "Apply least-privilege DB accounts so an injection cannot escalate.",
        ],
    },
    "xss": {
        "cwe": "CWE-79", "severity": "high", "title": "Cross-Site Scripting (XSS)",
        "owasp_2021": "A03", "owasp_2025": "A05",
        "desc": "User input is written to an HTML response without output encoding.",
        "owner": "Frontend / templating", "exposure": ["Accounts", "Data"],
        "impact": "An attacker can run script in victims' browsers: steal session cookies "
                  "and tokens, perform actions as the victim, deface pages, or deliver "
                  "phishing — leading to account takeover.",
        "fix": [
            "Output-encode untrusted data for the HTML context (escape < > \" ' &).",
            "Prefer auto-escaping template constructs; avoid raw/unescaped output.",
            "Sanitize rich HTML with an allow-list library (e.g. DOMPurify) when markup is needed.",
            "Add a Content-Security-Policy as defense in depth.",
        ],
    },
    "command_injection": {
        "cwe": "CWE-78", "severity": "high", "title": "OS Command Injection",
        "owasp_2021": "A03", "owasp_2025": "A05",
        "desc": "User input reaches an operating-system command interpreter.",
        "owner": "Backend / platform", "exposure": ["Systems", "Data", "Accounts"],
        "impact": "An attacker can run arbitrary commands on the server with the app's "
                  "privileges — full host compromise, data theft, lateral movement, and "
                  "persistence. Among the most severe outcomes possible.",
        "fix": [
            "Avoid shelling out; use native library APIs for the task instead.",
            "If a process must be spawned, pass arguments as a list and disable the shell.",
            "Never interpolate input into a command string; validate against a strict allow-list.",
            "Run the service as an unprivileged user and sandbox it.",
        ],
    },
    "code_injection": {
        "cwe": "CWE-94", "severity": "high", "title": "Code Injection",
        "owasp_2021": "A03", "owasp_2025": "A05",
        "desc": "User input reaches a dynamic code-evaluation sink (eval/exec).",
        "owner": "Backend", "exposure": ["Systems", "Data", "Accounts"],
        "impact": "An attacker can execute arbitrary application code, equivalent to full "
                  "server compromise — read secrets, alter logic, and pivot to the host.",
        "fix": [
            "Remove dynamic evaluation (eval/exec/new Function/deserialization of input).",
            "Replace with explicit parsing — e.g. a safe JSON/number parser or a dispatch map.",
            "If templating is needed, use a sandboxed engine with no code execution.",
        ],
    },
    "file_inclusion": {
        "cwe": "CWE-98", "severity": "high", "title": "File Inclusion",
        "owasp_2021": "A03", "owasp_2025": "A05",
        "desc": "User input controls an include/require path.",
        "owner": "Backend", "exposure": ["Systems", "Data"],
        "impact": "An attacker can include local or remote files — leaking source and "
                  "secrets, and often achieving code execution via a planted or remote file.",
        "fix": [
            "Never build an include/require path from input.",
            "Map a request value to an allow-list of known files instead of using it as a path.",
            "Disable remote includes; resolve and confine paths to an intended base directory.",
        ],
    },
    "path_traversal": {
        "cwe": "CWE-22", "severity": "medium", "title": "Path Traversal",
        "owasp_2021": "A01", "owasp_2025": "A01",
        "desc": "User input controls a filesystem path passed to a file operation.",
        "owner": "Backend", "exposure": ["Data"],
        "impact": "An attacker can read or write files outside the intended directory "
                  "(e.g. /etc/passwd, config, keys) using ../ sequences, exposing secrets "
                  "or corrupting files.",
        "fix": [
            "Resolve the final path and verify it stays within an allowed base directory.",
            "Use a safe basename / allow-list of filenames rather than the raw value.",
            "Reject path separators and traversal sequences in the input.",
        ],
    },
    "open_redirect": {
        "cwe": "CWE-601", "severity": "medium", "title": "Open Redirect",
        "owasp_2021": "A01", "owasp_2025": "A01",
        "desc": "User input controls a redirect target.",
        "owner": "Backend / auth", "exposure": ["Accounts"],
        "impact": "An attacker can send users to an attacker-controlled site from a "
                  "trusted link — enabling phishing and OAuth/token theft on login flows.",
        "fix": [
            "Redirect only to a server-side allow-list of paths or hosts.",
            "Accept a relative path or a short key that maps to a known URL, not a full URL.",
            "Reject absolute/scheme-relative targets (http(s):// and //host).",
        ],
    },
    "ssti": {
        "cwe": "CWE-1336", "severity": "critical", "title": "Server-Side Template Injection",
        "owasp_2021": "A03", "owasp_2025": "A05",
        "desc": "User input is used as the template source itself (not as data passed to a "
                "template), so the template engine evaluates attacker-written expressions.",
        "owner": "Backend / security engineering", "exposure": ["Systems", "Data", "Accounts"],
        "impact": "Template expressions run on the server: an attacker can read config and "
                  "secrets, and in Jinja2, Twig, EJS, Pug, Handlebars and most other engines "
                  "escalate to arbitrary code execution.",
        "fix": [
            "Never build a template from user input; load fixed template files and pass user "
            "values in as context variables.",
            "If users must author templates, use a sandboxed engine (Jinja2 SandboxedEnvironment, "
            "Twig sandbox) with a strict allow-list.",
            "Treat template source like code: review it and keep it out of request data.",
        ],
    },
    "ssrf": {
        "cwe": "CWE-918", "severity": "medium", "title": "Server-Side Request Forgery",
        "owasp_2021": "A10", "owasp_2025": "A01",
        "desc": "User input controls the URL of an outbound server request.",
        "owner": "Backend / platform", "exposure": ["Systems", "Data"],
        "impact": "An attacker can make the server call internal services and cloud "
                  "metadata endpoints — reaching systems behind the firewall and stealing "
                  "credentials or internal data.",
        "fix": [
            "Allow-list the hosts/schemes the server may call; deny by default.",
            "Resolve the target and block private, loopback and link-local ranges.",
            "Disable unneeded protocols and do not follow redirects to blocked hosts.",
        ],
    },
    "idor": {
        "cwe": "CWE-639", "severity": "high", "title": "Insecure Direct Object Reference (IDOR)",
        "owasp_2021": "A01", "owasp_2025": "A01",
        "desc": "A request-supplied object id reaches a data lookup with no ownership or "
                "access-control check.",
        "owner": "Backend / auth", "exposure": ["Data", "Accounts"],
        "impact": "An attacker can read or change other users' records by changing an id "
                  "in the request — a broken-access-control breach of confidentiality and "
                  "integrity across accounts.",
        "fix": [
            "Enforce an ownership/authorization check on every object access.",
            "Scope queries to the authenticated user (e.g. WHERE user_id = current_user).",
            "Prefer unguessable identifiers, but treat them as defense in depth, not the control.",
        ],
    },
    "missing_auth": {
        "cwe": "CWE-306", "severity": "high", "title": "Missing Authentication (Public Endpoint)",
        "owasp_2021": "A07", "owasp_2025": "A07",
        "desc": "A sensitive endpoint returns protected data with no authentication, so an "
                "unauthenticated caller can read it directly.",
        "owner": "Backend / auth", "exposure": ["Data", "Accounts"],
        "impact": "An attacker with no account can reach data or actions that should require "
                  "sign-in — reading other users' records or invoking privileged functions — "
                  "a broken-access-control breach that needs no credentials at all.",
        "fix": [
            "Require authentication on the endpoint (middleware, decorator, or route guard).",
            "Deny by default: make the framework reject unauthenticated requests before the handler runs.",
            "Add an authorization check once authenticated so identity is also scoped to the data.",
        ],
    },
    "weak_crypto": {
        "cwe": "CWE-327", "severity": "medium", "title": "Weak or Broken Cryptography",
        "owasp_2021": "A02", "owasp_2025": "A04",
        "desc": "A weak hash (MD5/SHA-1) or a broken cipher/mode (DES, 3DES, RC4, ECB) is used.",
        "owner": "Backend / security engineering", "exposure": ["Data", "Accounts"],
        "impact": "Hashes can be cracked or forged with commodity hardware, and weak "
                  "ciphers or ECB mode leak plaintext — exposing stored passwords, "
                  "tokens and confidential data after a database or traffic leak.",
        "fix": [
            "Hash passwords with a slow adaptive function (bcrypt, scrypt, Argon2) and a per-user salt.",
            "Use SHA-256 or stronger (or HMAC-SHA-256) for integrity and signatures.",
            "Replace DES/3DES/RC4 and ECB with AES-GCM or ChaCha20-Poly1305 using a fresh random nonce.",
            "Prefer a vetted high-level library (e.g. libsodium, Fernet) over hand-assembled primitives.",
        ],
    },
    "broken_tls": {
        "cwe": "CWE-295", "severity": "high", "title": "Improper Certificate Validation",
        "owasp_2021": "A07", "owasp_2025": "A07",
        "desc": "TLS certificate or hostname verification is disabled for an outbound connection.",
        "owner": "Backend / platform", "exposure": ["Data", "Accounts", "Systems"],
        "impact": "Anyone on the network path can impersonate the remote service and read "
                  "or alter the traffic — stealing credentials, API tokens and data, or "
                  "injecting malicious responses.",
        "fix": [
            "Remove verify=False / rejectUnauthorized:false / VERIFYPEER=false and keep verification on.",
            "For private CAs or self-signed dev certificates, trust the specific CA bundle instead.",
            "Keep hostname verification enabled (CURLOPT_SSL_VERIFYHOST=2, check_hostname=True).",
            "Never set NODE_TLS_REJECT_UNAUTHORIZED=0 outside throwaway local tests.",
        ],
    },
    "hardcoded_secret": {
        "cwe": "CWE-798", "severity": "high", "title": "Hard-coded Credentials or Key",
        "owasp_2021": "A07", "owasp_2025": "A07",
        "desc": "A key, secret, password, token or IV is embedded as a literal in source code.",
        "owner": "Backend / DevOps", "exposure": ["Accounts", "Data", "Systems"],
        "impact": "Anyone with read access to the repository, a build artifact or a leaked "
                  "copy of the code gains the credential — enabling token forgery, "
                  "decryption of stored data and access to connected services. Rotation "
                  "requires a code release.",
        "fix": [
            "Move secrets to environment variables or a secrets manager (Vault, AWS/GCP Secrets Manager).",
            "Rotate every secret that was ever committed and purge it from history.",
            "Generate keys and IVs at runtime with a CSPRNG; never reuse a static IV.",
            "Add secret scanning (pre-commit / CI) to block new literals.",
        ],
    },
    "weak_random": {
        "cwe": "CWE-338", "severity": "medium", "title": "Insecure Randomness",
        "owasp_2021": "A02", "owasp_2025": "A04",
        "desc": "A non-cryptographic PRNG (random, Math.random, rand/mt_rand/uniqid) generates a secret value.",
        "owner": "Backend / security engineering", "exposure": ["Accounts", "Data"],
        "impact": "Tokens, reset links, session ids and keys can be predicted from a few "
                  "observed outputs, enabling account takeover and forged credentials.",
        "fix": [
            "Use a CSPRNG: secrets.token_urlsafe / os.urandom (Python), crypto.randomBytes (Node), random_bytes (PHP).",
            "Make tokens at least 128 bits long and single-use with an expiry.",
            "Never derive secrets from time, uniqid() or a seeded generator.",
        ],
    },
    # --- OWASP A02: Security Misconfiguration (sbvf/sast/rules.py) ------------
    "debug_enabled": {
        "cwe": "CWE-489", "severity": "high", "title": "Debug Mode Enabled",
        "owasp_2021": "A05", "owasp_2025": "A02",
        "desc": "A debug/development flag is turned on (DEBUG=True, app.debug, WP_DEBUG).",
        "owner": "Backend / DevOps", "exposure": ["Systems", "Data"],
        "impact": "Debug mode returns stack traces, source and configuration to users, "
                  "leaking secrets and internals; some debuggers (e.g. Werkzeug) allow "
                  "arbitrary code execution on the server.",
        "fix": [
            "Disable debug in production; drive it from an environment variable that defaults off.",
            "Return generic error pages and log details server-side only.",
            "Verify the deployed build has DEBUG/APP_DEBUG false.",
        ],
    },
    "permissive_cors": {
        "cwe": "CWE-942", "severity": "medium", "title": "Permissive CORS Policy",
        "owasp_2021": "A05", "owasp_2025": "A02",
        "desc": "Cross-Origin Resource Sharing allows any origin (wildcard or reflected).",
        "owner": "Backend / platform", "exposure": ["Data", "Accounts"],
        "impact": "Any website can make credentialed requests and read the responses, so "
                  "a malicious page can exfiltrate a logged-in user's data from this API.",
        "fix": [
            "Allow only an explicit list of trusted origins; never '*' with credentials.",
            "Echo an origin back only after checking it against the allow-list.",
            "Scope CORS to the routes that truly need it.",
        ],
    },
    "insecure_cookie": {
        "cwe": "CWE-614", "severity": "medium", "title": "Insecure Cookie Flags",
        "owasp_2021": "A05", "owasp_2025": "A02",
        "desc": "A session or security cookie is set without the Secure and/or HttpOnly flag.",
        "owner": "Backend / auth", "exposure": ["Accounts"],
        "impact": "Without Secure the cookie is sent over plain HTTP and can be sniffed; "
                  "without HttpOnly it is readable by JavaScript, so an XSS turns into "
                  "session theft and account takeover.",
        "fix": [
            "Set Secure, HttpOnly and SameSite on session/auth cookies.",
            "In Django set SESSION_COOKIE_SECURE / CSRF_COOKIE_SECURE / *_HTTPONLY to True.",
            "Serve the app over HTTPS only.",
        ],
    },
    "security_misconfig": {
        "cwe": "CWE-16", "severity": "medium", "title": "Security Misconfiguration",
        "owasp_2021": "A05", "owasp_2025": "A02",
        "desc": "An insecure setting (wildcard ALLOWED_HOSTS, verbose error display, "
                "server fingerprint exposure).",
        "owner": "Backend / DevOps", "exposure": ["Systems", "Data"],
        "impact": "Loose configuration widens the attack surface: wildcard hosts enable "
                  "host-header attacks, verbose errors leak internals, and exposed version "
                  "banners help attackers target known flaws.",
        "fix": [
            "Pin ALLOWED_HOSTS to the real domains; disable display_errors/expose_php in production.",
            "Harden defaults and remove sample/admin endpoints before deploy.",
            "Review the deployment against a security configuration checklist.",
        ],
    },
    # --- OWASP A08: Software and Data Integrity Failures (sbvf/sast/rules.py) -
    "insecure_deserialization": {
        "cwe": "CWE-502", "severity": "high", "title": "Insecure Deserialization",
        "owasp_2021": "A08", "owasp_2025": "A08",
        "desc": "Data is deserialized with a format that can reconstruct arbitrary objects "
                "(pickle, marshal, PHP unserialize, node-serialize, unsafe YAML).",
        "owner": "Backend / security engineering", "exposure": ["Systems", "Data", "Accounts"],
        "impact": "If the serialized bytes are attacker-controlled, decoding them can "
                  "instantiate arbitrary objects and trigger code execution (RCE) or object "
                  "injection — a software & data integrity failure (OWASP A08) that can "
                  "fully compromise the server.",
        "fix": [
            "Never deserialize untrusted data with code-bearing formats (pickle/marshal/unserialize).",
            "Exchange data as JSON and validate it against a strict schema.",
            "Load YAML with a safe loader (yaml.safe_load / Loader=SafeLoader); in PHP pass allowed_classes=>false.",
            "If a rich format is unavoidable, sign the payload (HMAC) and verify before decoding.",
        ],
    },
    # --- Improvement 4.6: XXE (A02), JWT (A07), mass assignment (A08) ---------
    "xxe": {
        "cwe": "CWE-611", "severity": "high", "title": "XML External Entity (XXE)",
        "owasp_2021": "A05", "owasp_2025": "A02",
        "desc": "An XML parser is configured to expand entities or load external DTDs.",
        "owner": "Backend / security engineering", "exposure": ["Systems", "Data"],
        "impact": "A crafted XML document can make the parser read local files (config, "
                  "keys, /etc/passwd), reach internal hosts (SSRF) or exhaust memory "
                  "with nested entities.",
        "fix": [
            "Leave entity substitution and DTD loading off (drop LIBXML_NOENT / LIBXML_DTDLOAD, resolve_entities=True, noent: true).",
            "In Python prefer defusedxml for untrusted XML.",
            "Accept JSON instead of XML where the client allows it.",
        ],
    },
    "jwt_weak": {
        "cwe": "CWE-347", "severity": "high", "title": "JWT Not Properly Verified",
        "owasp_2021": "A02", "owasp_2025": "A04",
        "desc": "A JSON Web Token is decoded without signature or expiry checks, or the "
                "'none' algorithm is accepted.",
        "owner": "Backend / auth", "exposure": ["Accounts", "Data"],
        "impact": "Anyone can mint or replay a token with arbitrary claims (another user's "
                  "id, an admin role) and be treated as authenticated.",
        "fix": [
            "Always verify the signature with the expected key and an explicit algorithm allow-list.",
            "Never allow the 'none' algorithm; keep expiry (exp) checking on.",
            "Use the library's verify/decode-with-key API, not a decode-only helper, for authentication.",
        ],
    },
    "mass_assignment": {
        "cwe": "CWE-915", "severity": "medium", "title": "Mass Assignment",
        "owasp_2021": "A08", "owasp_2025": "A08",
        "desc": "The whole request body is bound onto a data model, or the model guards no fields.",
        "owner": "Backend / API", "exposure": ["Accounts", "Data"],
        "impact": "A client can set fields the form never offered, such as role, is_admin, "
                  "owner_id or balance, escalating privileges or tampering with data.",
        "fix": [
            "Bind only an explicit allow-list of fields ($request->validated(), ->only([...]), named fields).",
            "Declare $fillable on Laravel models instead of an empty $guarded.",
            "List serializer/form fields explicitly instead of '__all__'.",
        ],
    },
    # --- OWASP A10: Mishandling Exceptions (sbvf/sast/rules.py) ---------------
    "error_info_leak": {
        "cwe": "CWE-209", "severity": "medium", "title": "Sensitive Data in Error Message",
        "owasp_2021": "A04", "owasp_2025": "A10",
        "desc": "An exception message, stack trace or traceback is returned or echoed to the "
                "client instead of being logged server-side.",
        "owner": "Backend / security engineering", "exposure": ["Systems", "Data"],
        "impact": "Leaked exception text and stack traces reveal file paths, framework and "
                  "library versions, SQL, and internal logic — a reconnaissance aid that "
                  "lets an attacker fingerprint the stack and craft targeted exploits, and "
                  "can disclose secrets embedded in the error.",
        "fix": [
            "Return a generic error (and an opaque correlation id) to the client; never the exception text.",
            "Log the full exception and stack trace server-side only.",
            "Disable framework debug/verbose error pages in production.",
            "Add a catch-all error handler that maps unhandled exceptions to a 500 with no detail.",
        ],
    },
    "swallowed_exception": {
        "cwe": "CWE-390", "severity": "low", "title": "Swallowed or Overly Broad Exception",
        "owasp_2021": "A04", "owasp_2025": "A10",
        "desc": "An exception is caught and silently ignored (empty catch / except: pass) or a "
                "bare/overly broad handler hides the error condition.",
        "owner": "Backend / engineering", "exposure": ["Systems", "Data"],
        "impact": "Silently discarding an error lets the program continue in an unexpected "
                  "state — security checks that fail open, corrupted data written anyway, and "
                  "attacks that leave no trace because the failure was never logged or raised.",
        "fix": [
            "Catch the specific exception you can handle, not a bare except / catch (Throwable).",
            "At minimum log the exception; never leave the handler body empty.",
            "Re-raise or fail closed when the error means the operation cannot safely continue.",
        ],
    },
    # --- OWASP A03: Supply Chain (sbvf/sast/supply_chain.py) ------------------
    "unpinned_dependency": {
        "cwe": "CWE-1104", "severity": "low", "title": "Unpinned Dependency Version",
        "owasp_2021": "A06", "owasp_2025": "A03",
        "desc": "A dependency is declared with a floating or unbounded version "
                "(*, latest, a 1.x wildcard, or an open >= range) instead of a pinned version.",
        "owner": "DevOps / platform", "exposure": ["Systems", "Data"],
        "impact": "A floating version lets a later — possibly malicious or breaking — release "
                  "be pulled into the build without review, the entry point for "
                  "dependency-confusion and compromised-package supply-chain attacks.",
        "fix": [
            "Pin dependencies to exact versions (name==1.2.3 / \"dep\": \"1.2.3\").",
            "Commit a lockfile (package-lock.json, composer.lock, pip hashes) and install from it.",
            "Bump versions deliberately through a reviewed process (e.g. Dependabot PRs).",
        ],
    },
    "insecure_dependency_source": {
        "cwe": "CWE-829", "severity": "high", "title": "Insecure Dependency Source",
        "owasp_2021": "A08", "owasp_2025": "A08",
        "desc": "A dependency is fetched over an untrusted channel (http://, git:// or git+http).",
        "owner": "DevOps / platform", "exposure": ["Systems", "Data", "Accounts"],
        "impact": "Code pulled over a non-TLS or unverified channel can be tampered with in "
                  "transit or served from an attacker-controlled host, injecting malicious "
                  "code straight into the build and runtime.",
        "fix": [
            "Fetch dependencies only over HTTPS from a trusted registry.",
            "Replace http:// and git:// sources with https:// and pin to a commit hash or signed release.",
            "Mirror third-party packages into a vetted internal registry and verify integrity hashes.",
        ],
    },
    "vulnerable_dependency": {
        "cwe": "CWE-1395", "severity": "high", "title": "Vulnerable Dependency (Known CVE)",
        "owasp_2021": "A06", "owasp_2025": "A03",
        "desc": "A pinned dependency version carries a published security advisory "
                "(CVE / GHSA) according to the OSV.dev database. The advisory's own "
                "severity and fixed version are reported per finding; the finding "
                "class is rated high because a known-exploitable component is in use.",
        "owner": "DevOps / platform", "exposure": ["Systems", "Data", "Accounts"],
        "impact": "Running a dependency version with a published vulnerability means a "
                  "known, often weaponized, flaw ships in the product — the OWASP A03 "
                  "'vulnerable and outdated components' risk — exploitable without any "
                  "new bug in first-party code.",
        "fix": [
            "Upgrade the dependency to the fixed version named in the advisory.",
            "If no fix is available, remove or replace the component, or apply the advisory's workaround.",
            "Track advisories continuously (e.g. OSV / Dependabot) and re-scan lockfiles in CI.",
        ],
    },
    "hallucinated_dependency": {
        "cwe": "CWE-1357", "severity": "high",
        "title": "Hallucinated / Nonexistent Dependency",
        "owasp_2021": "A08", "owasp_2025": "A03",
        "desc": "A dependency is declared in a manifest but does not exist on its "
                "public registry (the registry returns 404 for the exact package "
                "name). AI coding assistants routinely invent plausible-looking "
                "package names; installing one is 'slopsquatting' — an attacker who "
                "registers that name controls code that runs on every install.",
        "owner": "DevOps / platform", "exposure": ["Systems", "Data", "Accounts"],
        "impact": "A declared-but-missing package name is an open supply-chain slot: "
                  "whoever registers it first (often an attacker watching for common "
                  "AI hallucinations and typos) gets arbitrary code execution on "
                  "every developer and CI machine that runs an install.",
        "fix": [
            "Remove the package or replace it with the correct, existing package name.",
            "Verify every dependency name against its registry before committing; do "
            "not trust names suggested by an AI assistant without checking.",
            "Pin to a lockfile and install with --frozen / --require-hashes so a "
            "later squatted registration cannot be pulled in silently.",
        ],
    },
    "suspicious_dependency": {
        "cwe": "CWE-1357", "severity": "medium",
        "title": "Suspicious Dependency (possible typosquat)",
        "owasp_2021": "A08", "owasp_2025": "A03",
        "desc": "A declared dependency's name is one character away from a widely-used "
                "package and was itself first published recently — the signature of a "
                "typosquat/slopsquat that impersonates a popular package to catch "
                "typos and AI name hallucinations. Heuristic: confirm the intended "
                "name before trusting it.",
        "owner": "DevOps / platform", "exposure": ["Systems", "Data", "Accounts"],
        "impact": "A one-character-off, recently-published look-alike of a popular "
                  "package is a common malware delivery vector: a single typo or an "
                  "AI-suggested near-miss pulls attacker-controlled code into the "
                  "build with the install privileges of the real package.",
        "fix": [
            "Confirm this is the package you intended; compare it to the popular "
            "package it resembles and use the correct name.",
            "If it is deliberate, pin it to a reviewed version in a lockfile and "
            "document why a look-alike name is expected.",
            "Install from a vetted internal mirror that only proxies approved names.",
        ],
    },
    # --- OWASP LLM Top 10 (sbvf/sast/python_analyzer.py, apps that USE an LLM) ---
    "llm_prompt_injection": {
        "cwe": "CWE-1427", "severity": "high",
        "title": "LLM Prompt Injection (untrusted input in instructions)",
        "owasp_2021": "A03", "owasp_2025": "A05", "owasp_llm": "LLM01:2025",
        "desc": "Untrusted request input flows into the INSTRUCTION part of an LLM "
                "prompt — a system/developer message, an `instructions` / `system` "
                "argument, or a role-less prompt string — so an attacker-controlled "
                "value can override the model's instructions (OWASP LLM01).",
        "owner": "Engineering", "exposure": ["Data", "Accounts", "Systems"],
        "impact": "Putting user input where the model reads its instructions lets an "
                  "attacker rewrite those instructions: exfiltrate the system prompt "
                  "or other users' data, bypass guardrails, or — when the model's "
                  "output drives tools, SQL, shell or HTTP — turn the injection into "
                  "downstream code/command/SSRF execution.",
        "fix": [
            "Keep untrusted input in a dedicated user-role message; never concatenate "
            "it into the system/developer instructions or a role-less prompt.",
            "State the trusted instructions separately and treat user text as data "
            "(delimit it and tell the model it is untrusted).",
            "Constrain and validate what the model is allowed to do with its output "
            "(allowlists, schemas) rather than trusting an instruction-level prompt.",
        ],
    },
    "llm_sensitive_info_in_prompt": {
        "cwe": "CWE-201", "severity": "high",
        "title": "Hard-coded Secret Sent in an LLM Prompt",
        "owasp_2021": "A02", "owasp_2025": "A04", "owasp_llm": "LLM02:2025",
        "desc": "A hard-coded secret / credential literal flows into a prompt sent to "
                "a third-party LLM API, disclosing it to the provider — and to any "
                "request logging or training retention on their side (OWASP LLM02).",
        "owner": "Engineering", "exposure": ["Accounts", "Data", "Systems"],
        "impact": "A secret placed in prompt text is transmitted to an external party "
                  "that has no need for it (CWE-201) and is routinely logged or "
                  "retained provider-side, so it must be treated as leaked and "
                  "rotated — quite apart from being a hard-coded credential in source.",
        "fix": [
            "Never put secrets in prompt text; pass credentials only where the SDK "
            "expects them (e.g. the client's `api_key` argument), from a secret store.",
            "Remove the literal from source, rotate it, and load it from an "
            "environment variable or secrets manager.",
            "Review what context is sent to the model so sensitive data is excluded.",
        ],
    },
    "llm_improper_output_handling": {
        "cwe": "CWE-1426", "severity": "high",
        "title": "Improper Handling of LLM Output (model output reaches a sink)",
        "owasp_2021": "A03", "owasp_2025": "A05", "owasp_llm": "LLM05:2025",
        "desc": "The text an LLM returns is treated as trusted and flows, unvalidated, "
                "into a dangerous sink — SQL, a shell/`os.system`, `eval`/`exec`, a "
                "template, rendered HTML, an outbound URL or a file path. Model output "
                "is attacker-influenceable (via the prompt or the training data), so "
                "this is a downstream injection with the LLM as the source (OWASP "
                "LLM05).",
        "owner": "Engineering", "exposure": ["Data", "Systems", "Accounts"],
        "impact": "Because the model's output is not under the application's control, "
                  "passing it straight to a code/command/SQL/HTML sink turns a prompt "
                  "injection (or a merely wrong completion) into the matching "
                  "injection vulnerability — RCE, SQL injection, SSRF, path traversal "
                  "or XSS — exactly as untrusted user input would.",
        "fix": [
            "Treat model output as untrusted: validate or constrain it (schemas, "
            "allowlists, numeric/enum parsing) before it reaches any sink.",
            "Use the sink's safe API — parameterized queries, argument lists instead "
            "of a shell, auto-escaping templates — so model text is never code.",
            "Never pass model output to `eval`/`exec` or a raw shell; if the model "
            "selects an action, map its answer to a fixed, server-side allowlist.",
        ],
    },
}

# OWASP Top 10 for LLM Applications (2025) category titles, for the classes that
# carry an ``owasp_llm`` code. Surfaced in SARIF only (a report/CSV column would
# change every scan's output); the web Top 10 owasp_2021/owasp_2025 above are the
# nearest-fit web categories (CWE-1427 and CWE-201 are on no official web Top 10
# list — see the nearest-category note below).
OWASP_LLM_2025 = {
    "LLM01:2025": "Prompt Injection",
    "LLM02:2025": "Sensitive Information Disclosure",
    "LLM05:2025": "Improper Output Handling",
}

# OWASP Top 10 category names, per edition. Each VULN_INFO class carries an
# ``owasp_2021`` and ``owasp_2025`` *code* (e.g. "A05"); these dicts give the
# human name for reports/compliance mapping. The reviewer asked for 2021 AND
# 2025 because the editions renumber (2025 is this project's primary: the
# engine's rule steps already use it). Codes are assigned by each class's CWE
# against the official per-category CWE lists at owasp.org/Top10 (error_info_leak's
# CWE-209 is listed under 2021 A04). A few classes whose CWE is in no Top 10 list
# for an edition are mapped to the nearest category: SSTI (CWE-1336, injection) in
# both editions; debug_enabled (CWE-489 -> A05 Security Misconfiguration) and
# swallowed_exception (CWE-390 -> A04 Insecure Design) in 2021, where the
# "mishandling of exceptional conditions" theme (2025 A10) had no own category.
# hallucinated_dependency / suspicious_dependency (CWE-1357) map to 2025 A03
# "Software Supply Chain Failures", which officially lists CWE-1357; the 2021
# editions list CWE-1357 in no category, so both map to the nearest, A08
# "Software and Data Integrity Failures" — whose guidance is to "Ensure libraries
# and dependencies ... are consuming trusted repositories" (installing a
# nonexistent or look-alike name is exactly an untrusted-source/integrity failure).
# llm_prompt_injection (CWE-1427), llm_sensitive_info_in_prompt (CWE-201) and
# llm_improper_output_handling (CWE-1426) are OWASP-LLM risks (LLM01 / LLM02 / LLM05;
# see owasp_llm + OWASP_LLM_2025); none of those CWEs is on any web Top 10 list, so
# they map to the nearest web category by theme: prompt injection and improper output
# handling (an LLM-sourced downstream injection) -> Injection (2025 A05 / 2021 A03); a
# secret disclosed to the model -> Cryptographic Failures (2025 A04 / 2021 A02).
OWASP_2021 = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery (SSRF)",
}
OWASP_2025 = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}


def owasp_label(vuln: str, edition: str = "2025") -> str:
    """Return e.g. "A05:2025 - Injection" for a vuln class, or "" if unmapped.

    `edition` is "2025" (default) or "2021".
    """
    info = VULN_INFO.get(vuln)
    if not info:
        return ""
    code = info.get("owasp_" + edition)
    names = OWASP_2025 if edition == "2025" else OWASP_2021
    if not code or code not in names:
        return ""
    return f"{code}:{edition} - {names[code]}"


# Injection vulnerability classes whose taint a *content-neutralising* sanitizer
# (a numeric cast, percent-/base64-encoding, etc.) renders safe. Deliberately
# excludes access-control classes like IDOR: casting a request id to an integer
# still yields a valid object reference, so it must not suppress an IDOR finding.
# A sanitizer tied to one class (htmlspecialchars -> xss, escapeshellarg ->
# command_injection) neutralises only that class; a universal sanitizer covers
# this whole set. See sbvf/sast/php.py and python_analyzer.py (improvement 4.1).
INJECTION_CLASSES = frozenset({
    "sqli", "xss", "command_injection", "code_injection",
    "file_inclusion", "path_traversal", "open_redirect", "ssrf", "ssti",
})

# How sure we are that a finding is real, in the three labels buyers understand:
#   proven   - reproduced against the running app (a live confirmation succeeded)
#   likely   - a static source -> sink taint flow was traced end to end
#   possible - a pattern or heuristic match (misconfiguration, crypto, secrets,
#              dependency manifests ...) with no traced flow
# The label never changes a finding's identity (it is not part of the fingerprint),
# so a finding that is later confirmed keeps the same id and just upgrades.
CONFIDENCE_LEVELS = ("proven", "likely", "possible")
CONFIDENCE_RANK = {"proven": 0, "likely": 1, "possible": 2}


def confidence_of(f: dict) -> str:
    """Confidence label for a serialized finding (a ``to_dict()`` result).

    Evidence wins: a successful live confirmation (``dynamic.confirmed``) is always
    ``proven``, even if a static label was set earlier. Otherwise an explicit valid
    ``confidence`` is used, else it is derived: a pattern-rule finding (``rule``
    set) -> possible, a taint flow (no rule) -> likely.
    """
    dyn = f.get("dynamic")
    if isinstance(dyn, dict) and dyn.get("confirmed"):
        return "proven"
    explicit = f.get("confidence")
    if explicit in CONFIDENCE_RANK:
        return explicit
    return "possible" if f.get("rule") else "likely"


def confidence_counts(findings: list) -> dict:
    """``{proven: n, likely: n, possible: n}`` over serialized findings."""
    out = {level: 0 for level in CONFIDENCE_LEVELS}
    for f in findings:
        out[confidence_of(f)] += 1
    return out


# Severity ordering for sorting the report (most serious first).
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
# Breka-style remediation urgency ladder, by severity.
SEVERITY_ACTION = {
    "critical": "Fix before the next release",
    "high": "Fix this sprint",
    "medium": "Schedule it",
    "low": "Track it",
}
# How each input method is phrased in the "how it got in" narrative.
_METHOD_PHRASE = {
    "GET": "a GET query parameter", "POST": "a POST body field",
    "REQUEST": "a request parameter", "PATH": "a URL path segment",
    "COOKIE": "a cookie", "HEADER": "a request header",
}


@dataclass
class Finding:
    """One statically-detected vulnerability, anchored to a source location."""

    vuln: str                     # key into VULN_INFO, e.g. "sqli"
    file: str                     # path relative to the scanned root
    line: int                     # 1-based line number of the sink
    sink: str                     # the dangerous construct, e.g. "mysqli_query"
    source: str                   # where the taint originated, e.g. "$_GET['id']"
    framework: str                # "php-native" | "yii" | "laravel" | ...
    code: str = ""                # the offending source line (trimmed)
    message: str = ""             # human-readable explanation
    column: int = 0               # best-effort column of the sink
    param: str = ""               # the request parameter carrying the taint (e.g. "id")
    method: str = "GET"           # how the input arrives: GET | POST | REQUEST | COOKIE | PATH | ...
    function: str = ""            # enclosing function (the request handler), "" at module level
    rule: str = ""                # pattern-rule id (non-taint findings), "" for taint findings
    how: str = ""                 # explicit "how it got in" narrative (overrides the taint one)

    @property
    def cwe(self) -> str:
        return VULN_INFO.get(self.vuln, {}).get("cwe", "CWE-000")

    @property
    def confidence(self) -> str:
        """Static confidence: a pattern rule is ``possible``, a taint flow ``likely``.
        (``proven`` is assigned by live confirmation, see sbvf.sast.confirm.)

        ``llm_improper_output_handling`` is ``possible``: its source is the model's
        own output, which is not a reproducibly attacker-controlled request input, so
        it is never dynamically confirmed and should not rank as ``likely``."""
        if self.vuln == "llm_improper_output_handling":
            return "possible"
        return "possible" if self.rule else "likely"

    @property
    def severity(self) -> str:
        return VULN_INFO.get(self.vuln, {}).get("severity", "low")

    @property
    def title(self) -> str:
        return VULN_INFO.get(self.vuln, {}).get("title", self.vuln)

    @property
    def impact(self) -> str:
        return VULN_INFO.get(self.vuln, {}).get("impact", "")

    @property
    def fix(self) -> list:
        return list(VULN_INFO.get(self.vuln, {}).get("fix", []))

    @property
    def owner(self) -> str:
        return VULN_INFO.get(self.vuln, {}).get("owner", "Engineering")

    @property
    def exposure(self) -> list:
        return list(VULN_INFO.get(self.vuln, {}).get("exposure", []))

    @property
    def action(self) -> str:
        return SEVERITY_ACTION.get(self.severity, "Track it")

    @property
    def how_in(self) -> str:
        """Per-finding 'how it got in' narrative from this taint path."""
        if self.how:
            return self.how
        where = _METHOD_PHRASE.get(self.method, "an untrusted input")
        param = f" '{self.param}'" if self.param else ""
        loc = f" in {self.framework}" if self.framework else ""
        handler = f" (handler {self.function})" if self.function else ""
        return (f"Untrusted input from {self.source} — {where}{param} — flows "
                f"unsanitized into {self.sink} at {self.location()}{handler}{loc}. "
                f"Because nothing encodes, validates or parameterizes it on the way, "
                f"an attacker-controlled value reaches the {self.title} sink.")

    def location(self) -> str:
        return f"{self.file}:{self.line}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(cwe=self.cwe, severity=self.severity, confidence=self.confidence,
                 title=self.title,
                 location=self.location(), impact=self.impact, fix=self.fix,
                 owner=self.owner, exposure=self.exposure, action=self.action,
                 how_in=self.how_in)
        return d

    def __str__(self) -> str:
        return (f"[{self.severity.upper():6}] {self.title} ({self.cwe})  "
                f"{self.location()}\n"
                f"         source: {self.source}  ->  sink: {self.sink}\n"
                f"         {self.code.strip()[:120]}")


@dataclass
class Step:
    """A single progress event emitted while scanning (streamed to the UI)."""

    kind: str                     # "detect" | "file" | "source" | "finding" | "summary"
    text: str                     # one-line log message
    data: dict = field(default_factory=dict)
