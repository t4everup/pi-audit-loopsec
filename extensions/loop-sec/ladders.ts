/**
 * pi-audit-loopsec — extensions/loop-sec/ladders.ts
 *
 * The exploitation ladder for each vulnerability class.
 *
 * -----------------------------------------------------------------------
 * Why this is in the extension and not in a skill
 * -----------------------------------------------------------------------
 *
 * The extension is a MECHANISM: it has an opinion about how a claim is recorded
 * and falsified, and none about what a PHP type-juggling bug looks like. That is
 * deliberate — a tool that shipped a vulnerability encyclopedia would be wrong
 * about most of it.
 *
 * But there is one thing it must know: **the standard axes of depth for a class.**
 * Not how to exploit anything — just the questions. Without them a confirmed SSRF
 * is examined until the model's own recall runs out, and the axes it happens not
 * to think of are never asked about:
 *
 *   confirmed: the server fetches a caller-directed URL, file:// included
 *   never asked: is the response reflected back? (the echo channel)
 *
 * An unasked axis is not a gap in the report — it is a gap the report cannot see.
 * That is what this file fixes, and it is the smallest amount of domain knowledge
 * that closes it.
 *
 * -----------------------------------------------------------------------
 * The shape of an axis
 * -----------------------------------------------------------------------
 *
 * Every axis is phrased as a QUESTION that can be answered by reading code, and
 * the answer is meant to become a GATE hypothesis (`Hypothesis.requires`) rather
 * than prose. The ladder does not report anything itself: it feeds the two
 * moments where the model can still act on it — the confirmation of a finding,
 * and the round that goes deeper on one.
 *
 * `keyAxis` is the one that decides whether the finding is worth anything at all.
 * An SSRF with no echo channel and no out-of-band path is a much weaker finding
 * than the same code with one, and the difference is not visible in the sink.
 */

import type { HypothesisCategory } from "./types.js";

export interface Ladder {
  /**
   * The depth axes, in the order worth checking.
   *
   * Each is a question answerable from source, phrased so that a "no" is as
   * useful as a "yes" — the point is to settle it, not to confirm it.
   */
  axes: string[];
  /**
   * The axis that decides whether the finding is USABLE, as opposed to merely
   * real. If only one is checked, it should be this one.
   */
  keyAxis: string;
}

/**
 * The ladders.
 *
 * Scoped to the classes that carry pre-auth high-severity findings. A class with
 * no entry gets a generic fallback rather than nothing — see `ladderFor`.
 */
export const LADDERS: Partial<Record<HypothesisCategory, Ladder>> = {
  ssrf: {
    keyAxis:
      "ECHO CHANNEL — is any part of the fetched response reflected to the attacker (body, status, headers, timing, error text)? Full echo / semi-blind / fully blind decides whether this is a file-read primitive or a port-scan at best.",
    axes: [
      "ECHO CHANNEL — is any part of the fetched response reflected back (body, status, headers, timing, error text)? Full echo / semi-blind / fully blind.",
      "PROTOCOL ALLOWLIST — is the URL scheme restricted? file:// (local file read), gopher:// and dict:// (protocol smuggling to internal services), ftp://, jar://.",
      "REDIRECTS — does the fetcher follow 3xx? A redirect to an internal address walks straight past a hostname allowlist.",
      "INTERNAL REACH — can it reach 127.0.0.1, RFC1918 ranges, 169.254.169.254 (cloud metadata), or a Docker/container socket?",
      "BLIND EXFIL — with no echo, can the result leave any other way (DNS, a second request, an error message, timing)?",
      "REQUEST SHAPE — are method, headers or body attacker-controlled (CRLF injection, Host override, custom auth headers)?",
    ],
  },
  deserialization: {
    keyAxis:
      "GADGET CHAIN — is a usable gadget actually on the classpath, at the right version? Without one this is a crash, not an RCE.",
    axes: [
      "GADGET CHAIN — is a usable gadget on the classpath at the right version (commons-collections, beanutils, spring, hibernate, snakeyaml, …)?",
      "TYPE RESTRICTION — is there an ObjectInputFilter, resolveClass override, allowed-types list or safe-mode, and does it actually cover this path?",
      "INPUT CONTROL — are the bytes fully attacker-controlled, or encoded / signed / encrypted / re-serialized before they reach readObject?",
      "ENTRY PRECONDITION — what does it take to reach this entry point (authentication, a writable row, an uploaded file, a queue message)?",
      "ENGINE — which deserializer is it (Java native, Jackson default typing, SnakeYAML, pickle, PHP unserialize, .NET BinaryFormatter), and does that change the gadget set?",
      "ESCALATION — if the payload cannot execute, can it still be used (file write, SSRF via URL fields, auth bypass via type confusion)?",
    ],
  },
  "command-injection": {
    keyAxis:
      "SHELL REACH — does the value actually reach a shell, or is it passed as an argv element to exec without a shell? The latter is not injectable.",
    axes: [
      "SHELL REACH — does the value reach a shell (`sh -c`, `system`, backticks) or an argv element of exec? Only the first is injectable.",
      "SEPARATORS — are ; | & ` $() newline filtered, and is the filter applied before or after decoding?",
      "QUOTE ESCAPE — can the value close an existing quote and escape into the command?",
      "ALLOWLIST BYPASS — is the blocklist bypassable (encoding, wildcards, variable expansion, path prefixes, argument injection with a leading dash)?",
      "BLIND CONFIRMATION — with no echo, can execution be confirmed at all (timing, DNS, a file it writes, an error code)?",
      "PRIVILEGE — which user does the process run as, and what does that reach?",
    ],
  },
  "path-traversal": {
    keyAxis:
      "READ OR WRITE — a write primitive is usually RCE (config, cron, template, plugin); a read primitive is disclosure. They are different findings with different impact.",
    axes: [
      "READ OR WRITE — is this a read or a write primitive? A write is usually RCE; a read is disclosure.",
      "ENCODING BYPASS — are %2e%2e, ..%2f, double-encoding, UTF-8 overlong, backslash or a trailing dot stripped by a filter that runs before decoding?",
      "ABSOLUTE PATH — does a leading / or a scheme-qualified path bypass the base directory entirely?",
      "PREFIX BYPASS — can a prefix check be walked past (/var/www/../../etc/passwd, or a sibling directory sharing the prefix)?",
      "SYMLINKS — is there a writable directory whose symlink the traversal can follow?",
      "DOWNSTREAM PARSING — is the read content parsed afterwards (a template, a config, an image library)? That turns a read into code execution or injection.",
    ],
  },
  "arbitrary-file-read": {
    keyAxis:
      "WHAT IS ACTUALLY READABLE — which files does the process user own or have read access to, and is any of them a credential store?",
    axes: [
      "SCOPE — which files can actually be read (process user's permissions, container filesystem, mounted secrets)?",
      "SECRETS — are credentials, keys, tokens or connection strings reachable (.env, config, keytabs, cloud metadata files)?",
      "EXFIL — is the file content returned, or only a derived value (a length, a hash, an error)?",
      "BYPASS — encoding, absolute path, symlink, or a prefix check that can be walked past?",
      "CHAIN — does a readable file unlock the next step (a private key, a session secret, a password that grants admin)?",
    ],
  },
  "arbitrary-file-write": {
    keyAxis:
      "WHERE DOES IT LAND — a write into a web-served, executable, or config-read directory is RCE; a write into a temp directory is usually not.",
    axes: [
      "DESTINATION — where does the write land? Web-served, auto-included, config-parsed, cron-read, or template-scanned directories are the RCE paths.",
      "CONTENT CONTROL — is the written content fully attacker-controlled, or wrapped in a template/header?",
      "EXTENSION — can the name be chosen, or is it fixed?",
      "TRAVERSAL — can the path escape the intended directory?",
      "TRIGGER — what makes the written file execute or get read (a request, a restart, a scheduled job)?",
    ],
  },
  "file-upload": {
    keyAxis:
      "EXECUTABILITY — can the uploaded file be requested and executed? Everything else is a step toward that or a separate finding.",
    axes: [
      "EXECUTABILITY — is the upload directory web-served, and will the server execute the uploaded type?",
      "TYPE CHECK BYPASS — is the extension/content-type/magic-byte check bypassable (double extension, null byte, polyglot, content-type spoof, .htaccess)?",
      "FILENAME CONTROL — is the name attacker-chosen, and can it traverse (../) or overwrite an existing file?",
      "PARSING — does an image/document library parse it (ImageMagick, Ghostscript, a PDF parser)? That is its own RCE path.",
      "AUTH — does reaching the upload require authentication?",
    ],
  },
  xxe: {
    keyAxis:
      "ENTITY RESOLUTION — is external entity resolution actually enabled on this parser instance? Most modern defaults disable it, and that settles the finding.",
    axes: [
      "RESOLUTION — is DOCTYPE/external-entity resolution enabled (disallow-doctype-decl false, external-general-entities true, no secure processing)?",
      "ECHO — does the entity's value appear in the response? Blind XXE needs out-of-band.",
      "OUT-OF-BAND — can an external DTD plus a parameter entity exfiltrate the content?",
      "FILE READ — does file:// work from the entity, and what is readable?",
      "SSRF — can the entity point at internal services or cloud metadata? That is the SSRF ladder from here.",
      "BILLION LAUGHS — is entity expansion bounded (a DoS finding, lower value but real)?",
    ],
  },
  sqli: {
    keyAxis:
      "REAL PARAMETERIZATION — is the value bound as a parameter, or interpolated into the string? Partial parameterization (ORDER BY, LIMIT, table names) is still injectable.",
    axes: [
      "PARAMETERIZATION — bound parameter or string interpolation? ORDER BY / LIMIT / identifiers are the places that stay injectable.",
      "INJECTION TYPE — string, numeric, ORDER BY, LIMIT, IN, LIKE? Each needs a different payload shape.",
      "ECHO — UNION / error-based / boolean-blind / time-blind? What is actually visible?",
      "DB PRIVILEGE — can the DB user read files, write files, stack queries, or reach other schemas?",
      "SECOND ORDER — is the value stored and later used in a query (a profile field, a log, a cached key)?",
      "PRE-AUTH — is the endpoint reachable without authentication?",
    ],
  },
  ssti: {
    keyAxis:
      "SANDBOX — is the template engine running sandboxed? An unsandboxed Jinja2/Twig/Freemarker expression is RCE; a sandboxed one is usually not.",
    axes: [
      "ENGINE AND VERSION — which engine, which version? The escape set is version-specific.",
      "SANDBOX — is SandboxedEnvironment / a restricted mode enabled, and does it block attribute access and dunder traversal?",
      "ECHO — is the rendered output returned to the attacker? Blind SSTI needs a different confirmation.",
      "REACH — can the expression reach os/exec, a file read, or an environment variable?",
      "INPUT PATH — is the template SOURCE attacker-controlled, or only a value interpolated into a fixed template?",
    ],
  },
  "auth-bypass": {
    keyAxis:
      "WHAT THE CHECK ACTUALLY READS — read the guard's body, not its name: which input does it validate, and is that the same input the handler acts on? A guard on one source and a handler on another is the whole class.",
    axes: [
      "PARAMETER SOURCE CONFUSION — does the guard read the same SOURCE the handler reads (query string vs JSON body vs header vs cookie vs path segment)? Put a value the guard accepts where the guard looks, and a different value where the handler looks. Measured: a guard reading `request.getParameter(\"id\")` next to a handler reading `@RequestBody.id` turned a post-auth expression injection into a CRITICAL pre-auth RCE.",
      "THE CHECK ITSELF — read the guard's body. A function called `requireAuth` that returns early on a missing header is a bypass, not a guard; one that returns true when no handler bean is configured is a guard that nobody implemented.",
      "GLOBAL ENFORCEMENT — a parent class, middleware, framework default or event listener that applies a check this handler does not (denyAccessUnlessGranted, #[IsGranted], a firewall rule, an auth middleware)?",
      "ENTRY POINT — does the firewall / gateway / entry_point reject before the handler is reached (a token API, an IP allowlist, a base authenticator)?",
      "ROUTE ALIASES — is the same handler reachable by another path, method, version prefix, or with a trailing slash / different case?",
      "NORMALIZATION — can a path or header be normalized differently by the proxy and the app (//admin, /admin/../admin, %2f, X-Forwarded-*)?",
      "THE SAME CLASS — do OTHER handlers extending the same base class or sharing the same helper also skip the check?",
      "DEFAULT DENY — is authorization opt-in per handler (so the next handler forgets it) or deny-by-default?",
    ],
  },
  idor: {
    keyAxis:
      "OWNERSHIP CHECK — is the object's owner compared to the caller, or is the id simply looked up? The check must exist, not be implied by the id being unguessable.",
    axes: [
      "OWNERSHIP — is the owner compared to the caller, or is the object fetched by id alone?",
      "ID SHAPE — sequential integer, UUID, or hashed? Unguessable is not authorization.",
      "ENUMERATION — can ids be listed or derived, and is there any rate limit?",
      "READ OR WRITE — can the object be modified or deleted, not just read?",
      "TRANSITIVE — does the leaked object carry an id that unlocks another object (a tenant, an account, a file)?",
    ],
  },
  "privilege-escalation": {
    keyAxis:
      "WHAT THE NEXT ROLE BUYS — which privilege boundary is actually crossed, and what does the other side of it reach?",
    axes: [
      "BOUNDARY — which privilege boundary is crossed (anonymous→user, user→admin, tenant→tenant, user→service)?",
      "WHAT IT BUYS — what does the other side reach that the current side does not?",
      "ENFORCEMENT SITE — where is the check applied, per-route or globally, and can the route be reached without it?",
      "PERSISTENCE — does the escalation persist, or only for the current request?",
      "CHAIN — does it combine with an authenticated RCE to become pre-auth?",
    ],
  },
  "info-disclosure": {
    keyAxis:
      "WHAT IT UNLOCKS — is the disclosed value usable for the next step (a credential, a path, a version with a known bug, a token), or is it only noise?",
    axes: [
      "CONTENT — credentials, tokens, internal paths, version numbers, stack traces, or personal data?",
      "NEXT STEP — does it unlock something (a known-CVE version, a private key, a session secret, an internal hostname)?",
      "PRE-AUTH — is it reachable without authentication?",
      "BULK — can it be enumerated at scale, or is it one record?",
      "ECHO — does the response confirm the disclosure, or is it inferred?",
    ],
  },
  "hardcoded-secret": {
    keyAxis:
      "IS IT STILL LIVE — a secret in a public repo is only a finding if it still authenticates. Test the scope before rating it.",
    axes: [
      "LIVENESS — does the credential still authenticate?",
      "SCOPE — what does it reach (which service, which tenant, which permission level)?",
      "EXPOSURE — is it in the shipped artefact, the image, the client bundle, or version history?",
      "ROTATION — is it the same secret in production, or a development default that is overridden?",
    ],
  },
  "open-redirect": {
    keyAxis:
      "WHAT IT CHAINS WITH — a bare redirect is low; a redirect that carries a token, a code or a session to an attacker host is account takeover.",
    axes: [
      "TARGET CONTROL — is the destination fully attacker-chosen, or restricted to a path?",
      "BYPASS — //evil.com, /\\evil.com, @evil.com, a subdomain suffix match, a backslash, a scheme-relative URL?",
      "CREDENTIAL CARRY — does the redirect carry a token, a code, a cookie or a header to the target?",
      "CHAIN — does it feed an SSRF (server follows it) or an XSS (javascript: target)?",
    ],
  },
  "race-condition": {
    keyAxis:
      "WINDOW AND REPETITION — is the window wide enough to hit, and can the action be repeated enough times to matter?",
    axes: [
      "WINDOW — how wide is the gap between check and use, and is it hit in practice?",
      "CONCURRENCY — how many parallel requests are needed, and is there a lock or rate limit?",
      "EFFECT — what does winning the race buy (double spend, quota bypass, privilege grant, TOCTOU on a file)?",
      "PERSISTENCE — is the effect durable or overwritten by the loser?",
    ],
  },
  rce: {
    keyAxis:
      "THE LAST STEP — what turns this into code execution, and is that step actually reachable from here?",
    axes: [
      "SINK — which exact call executes (eval, system, deserialize, template, native)?",
      "INPUT PATH — how does attacker input reach it, and is any part of it constrained?",
      "CONSTRAINTS — length, charset, encoding, escaping, or an allowlist that has to be worked around?",
      "PRE-AUTH — is the entry reachable without authentication?",
      "GATES — what else must hold for this to work, and has each been verified?",
    ],
  },
  nosqli: {
    keyAxis:
      "OPERATOR INJECTION — can the value arrive as a STRUCTURE (an object with $ne/$gt/$regex/$where) rather than a scalar, or be coerced into one by a parser that accepts JSON where the handler expected a string?",
    axes: [
      "TYPE CONFUSION — does the parameter accept an object/array where a string was expected (GET param parsing, JSON body, form nesting, `a[$ne]=1`)?",
      "OPERATOR REACH — is the value interpolated into the query as-is, or bound? Is there a shape check before it reaches the driver?",
      "AUTH BYPASS — can a login query (`{username: x, password: {$ne: null}}`) return a row without the password ever being verified?",
      "JS EXECUTION — is `$where`/`$expr` (or a map-reduce) reachable, which turns the query into server-side JavaScript?",
      "TIMING OR ERROR — with no echo, can a condition be confirmed via response time or a driver error message?",
      "PRE-AUTH — is the entry reachable without authentication?",
    ],
  },
  "ldap-injection": {
    keyAxis:
      "FILTER ASSEMBLY — is the attacker value interpolated into the filter string (so `*` and `)(` change the filter's shape), or escaped by the library's own escaper?",
    axes: [
      "FILTER ASSEMBLY — string concatenation into a filter vs an escaped/bound parameter. `*)(uid=*))(|(uid=*` is the whole class.",
      "AUTH BYPASS — can the login filter be satisfied without knowing the password (`(&(uid=x)(userPassword=*)`) or by truncating it?",
      "ATTRIBUTE ENUMERATION — can a wildcard or a boolean condition be used to confirm a value character by character?",
      "DN INJECTION — is the attacker value used in a DN or a base DN (where commas and `=` change the scope rather than the filter)?",
      "BIND IDENTITY — does the search run as the attacker's identity or as a service account with read access to everything?",
      "ERROR ECHO — are LDAP errors (or a response difference) visible enough to confirm a guessed condition?",
    ],
  },
  "header-injection": {
    keyAxis:
      "NEWLINE SURVIVAL — does attacker input reach a response or request header VALUE with CR/LF (or a bare LF, or an encoding that decodes to one) intact at the moment the header is serialised?",
    axes: [
      "NEWLINE SURVIVAL — is the value written to a header after being decoded, and does the framework reject \\r\\n (modern ones do — check the version, and check any raw-socket or reverse-proxy path)?",
      "WHAT IS INJECTABLE — a response header (Set-Cookie, Location, Content-Type) or a REQUEST header on an outbound call (that is request smuggling or SSRF-shaped)?",
      "SET-COOKIE — can a session or CSRF cookie be written with an attacker-chosen value, or its flags dropped (HttpOnly/Secure/Path)?",
      "LOCATION — can a redirect target be split so the rest becomes a header of the attacker's choosing?",
      "CACHE — does anything cache the response by a key that does not include the injected input (cache poisoning)?",
      "DOUBLE DECODE — does the value get decoded again further down the stack (a proxy, a WAF normaliser, a second parse)?",
    ],
  },
  "memory-safety": {
    keyAxis:
      "ATTACKER LENGTH — can attacker-controlled data decide the SIZE of a copy/allocation/index, or only its content? Content alone is rarely enough; the length is what overflows.",
    axes: [
      "LENGTH CONTROL — is the size, count, or index derived from attacker input (length field, content-length, count of parsed elements)?",
      "BOUNDS — what enforces the destination size (a fixed buffer, a checked copy, a safe API)? Read the copy itself, not the wrapper's name.",
      "ALLOCATION MATH — integer overflow/underflow in a size calculation (multiplication by a count, subtraction of a header), or a signedness mismatch?",
      "LIFETIME — use-after-free or double-free: can an object be freed by a request and still referenced by another path (a cache, a list, a deferred callback)?",
      "PARSE-THEN-USE — does a parser (image, archive, font, video, protobuf) produce a length the code trusts without re-checking?",
      "REACHABILITY — is this path inside a request handler, a background worker, or a CLI (which determines whether it is remote)?",
      "MITIGATIONS — ASLR/DEP/stack canaries/RELRO present in the build, or does the codebase disable them?",
    ],
  },
  "weak-crypto": {
    keyAxis:
      "WHAT THE WEAKNESS UNLOCKS — a weak hash over a random nonce is not a finding; the same weakness over a session token, a password, or a signature is a takeover. Name the value it protects.",
    axes: [
      "PROTECTED VALUE — what does this algorithm protect: a password, a session token, an API signature, a file, a transport?",
      "ALGORITHM CHOICE — MD5/SHA1 for integrity, ECB mode, DES/RC4, a custom construction, or a MAC-then-encrypt order?",
      "KEY MANAGEMENT — key length, where it comes from (a constant, the password itself, a KDF with too few iterations), rotation, and who can derive it.",
      "NONCE/IV — reused, predictable, all-zero, or derived from a counter the attacker can predict?",
      "COMPARISON — is a MAC/token compared with a non-constant-time equality (early exit on the first differing byte)?",
      "VERIFICATION — is the signature actually checked, or verified and then ignored? Are multiple algorithm families accepted (alg confusion)?",
      "CHAIN — does breaking it yield a forged session, a forged signature, or a decrypted secret that reaches somewhere else?",
    ],
  },
  "session-fixation": {
    keyAxis:
      "TOKEN LIFECYCLE ACROSS THE PRIVILEGE CHANGE — is the session identifier ISSUED FRESH at login, or is a pre-authentication value kept? The finding is that the old value is still valid afterwards.",
    axes: [
      "ROTATION AT LOGIN — does the server issue a NEW session id on authentication, and invalidate the pre-auth one?",
      "ROTATION AT PRIVILEGE CHANGE — password change, 2FA step-up, impersonation, elevation: same question.",
      "ATTACKER-SET — can an attacker make the victim USE a known id (a cookie set from a sibling domain / subdomain / a URL parameter / a response-splitting primitive)?",
      "TRANSPORT — HttpOnly, Secure, SameSite; is the id exposed in a URL, a referrer, or a log?",
      "SCOPE — one id shared across applications on the same parent domain, or across a trust boundary?",
      "INVALIDATION — does logout, password change, or account disable actually kill existing sessions server-side?",
    ],
  },
  misconfiguration: {
    keyAxis:
      "REACHABILITY — is the misconfigured thing actually reachable from the position the attacker occupies?",
    axes: [
      "REACHABILITY — is it exposed to the attacker's position (network, authentication, deployment)?",
      "DEFAULT VS OVERRIDDEN — is this the shipped default, or is it overridden in the real deployment?",
      "IMPACT — what does it enable (anonymous access, debug output, directory listing, an open admin interface)?",
      "CHAIN — does it unlock a further step?",
    ],
  },
  /*
   * ---- THE CLASSES ADDED FOR PRE-AUTH 0DAY WORK ------------------------------------------------
   *
   * The first twenty-five covered the classic web classes. These are the ones a pre-auth hunt
   * actually meets on modern targets and that had no axes at all — so an item enumerated with
   * `categories: ["prototype-pollution"]` fell through to `ladderFor`'s generic four questions,
   * which are true of everything and decisive about nothing. A class without axes is a class the
   * tool cannot be deep about.
   *
   * Each is written as the ONE question that decides it, then the checks in the order worth making.
   */
  "prototype-pollution": {
    keyAxis:
      "THE MERGE SINK, NOT THE INPUT — does anything merge a request-derived key path into an object (deepMerge / merge / assign / set / qs / unflatten / lodash.set)? `__proto__` and `constructor.prototype` are the two spellings that matter.",
    axes: [
      "SINK — which helper merges an attacker-shaped object into a shared one? Object spread does not pollute; a recursive merge does.",
      "KEY REACHABILITY — is the key path attacker-shaped (`a[__proto__][x]`, a dotted path, a JSON body flattened)? A denylist is only as good as its spellings (unicode escapes, `constructor[prototype]`, case).",
      "ORDER — does the merge happen BEFORE the guard reads its config (feature flags, `isAdmin`, allowlists stored on a plain object)?",
      "GADGET — after pollution, WHO reads the polluted property? That is where this becomes RCE: child_process `options.shell`/`env`, template engine options/cache keys, `execArgv`, YAML/EJS rendering, a serializer's `toJSON`.",
      "CLIENT SIDE — does the same code run in a browser (query-string parsing, `location.hash` → merge), i.e. is it DOM XSS instead?",
      "PRE-AUTH — is the merging endpoint reachable without a session? Most pollution bugs are, because it happens while parsing the request.",
    ],
  },
  jwt: {
    keyAxis:
      "WHO CHOOSES THE ALGORITHM — is `alg` taken from the header the attacker supplied (none / HS256-signed-with-the-public-key / RS256→HS256 confusion), or pinned server-side?",
    axes: [
      "ALG PINNING — is the algorithm whitelisted in code, or read from the token? Check every library call, including the ones in middleware you did not write.",
      "KEY SOURCE — is the HMAC secret a shipped default, a short string, or the public key (the classic confusion)? Does `kid` index a file path or a database row the attacker can influence?",
      "SIGNATURE — is `verify` actually called, and is its RESULT checked? A decoded-but-unverified payload used for identity is a full bypass with a hand-written token.",
      "CLAIMS — `exp`, `nbf`, `aud`, `iss`: is each checked, and is an expired token only soft-rejected (the field read but not enforced)?",
      "TOKEN IN PLACES — the same token in a cookie, an `Authorization` header, a query parameter, a websocket subprotocol: does every reader verify it the same way?",
      "PRE-AUTH — a forged token needs no account, so this class is pre-auth by definition once the signature check is broken.",
    ],
  },
  oauth: {
    keyAxis:
      "HOW redirect_uri IS MATCHED — exact string, prefix, subdomain, path traversal, or registered-but-ignored? Anything weaker than exact match hands the code to the attacker.",
    axes: [
      "redirect_uri MATCHING — exact vs prefix vs wildcard vs suffix. `https://good.example.com.evil.tld`, `https://good.example.com/../evil`, and an extra path segment all pass a naive check.",
      "STATE / PKCE — is `state` required and verified per session, and is PKCE enforced for public clients? Without them, login CSRF and code injection are open.",
      "CODE BINDING — is the code bound to the client_id and the exact redirect_uri it was issued for, and is it single-use?",
      "IMPLICIT / HYBRID — is a token ever returned in the fragment, or does the flow allow `response_type=token`?",
      "ACCOUNT LINKING — is a new identity bound to an existing account by an unverified email or an attacker-supplied `sub`?",
      "PRE-AUTH — the entire flow is unauthenticated by design; the question is only which step is unchecked.",
    ],
  },
  "request-smuggling": {
    keyAxis:
      "THE TWO PARSERS DISAGREE ON THE MESSAGE BOUNDARY — does the front end and the back end resolve `Content-Length` vs `Transfer-Encoding` (and repeated or obfuscated headers) the same way?",
    axes: [
      "TOPOLOGY — is there a proxy/CDN/load balancer in front (nginx→gunicorn, HAProxy→Tomcat, CloudFront→ALB)? No second parser, no smuggling.",
      "TE HANDLING — `Transfer-Encoding: chunked` reaching the backend: rejected, stripped, or honoured? CL.TE and TE.CL are the two shapes.",
      "HEADER OBFUSCATION — `Transfer-Encoding: xchunked`, `Transfer-encoding: chunked`, a space before the colon, a duplicate TE header: does one layer normalise and the other not?",
      "HTTP/2 DOWNGRADE — does an H2 front end synthesise `Content-Length` for a body that also carries `Transfer-Encoding` when it converts to H1?",
      "WHAT IT BUYS — which request is smuggled, and does it reach a path behind authentication (the prefix of the victim's next request is attacker-chosen)?",
      "PRE-AUTH — smuggling is a pre-auth primitive by construction; it needs no account, only a socket.",
    ],
  },
  "parameter-pollution": {
    keyAxis:
      "SAME NAME, TWO READERS — does the guard read one source (query, first value) while the code acting on it reads another (body, last value)?",
    axes: [
      "SOURCE MISMATCH — validation on `request.args` but use of `request.json` (or `getParameter` vs `@RequestBody`): the same name arriving twice with different values.",
      "HPP ORDER — with `?a=1&a=2`, does the framework hand over the first, the last, or an array? Whichever the check reads is not necessarily whichever the sink uses.",
      "ARRAY FLATTENING — does `a[]=x` collapse to a string, become a list, or get concatenated (`a=1&a[]=2`)?",
      "PATH VS QUERY — the same name in the route template and in the query string, with the router preferring one and the handler the other.",
      "ENCODING VARIANTS — `a`, `A`, `a%00`, `a.` — does one layer normalise and the other not?",
      "PRE-AUTH — this is a bypass of a check, so the question is whether the endpoint itself needs a session first.",
    ],
  },
  "mass-assignment": {
    keyAxis:
      "WHITELIST OR BIND-ALL — is the request body copied field-by-field, or bound wholesale onto the entity (BeanUtils.copyProperties / populate / fill / model binding / `{...body}`)?",
    axes: [
      "BINDING MODE — explicit assignment, a whitelist, or reflection over every field the body names?",
      "SENSITIVE FIELDS — `role`, `isAdmin`, `ownerId`, `tenantId`, `balance`, `passwordHash`, `verified`, `enabled`, `id`: is each one writable through this endpoint?",
      "NESTED / COLLECTIONS — does a nested object or a list of child records bind too (`permissions: [...]`, `roles: [{id:1}]`)?",
      "READ-ONLY BY CONVENTION — a field the UI never sends is not a field the binder ignores.",
      "UPDATE VS CREATE — the create path often has a stricter DTO than the update path; check both.",
      "PRE-AUTH — usually post-auth, and the escalation (self → admin) is the point.",
    ],
  },
  graphql: {
    keyAxis:
      "PER-RESOLVER OR PER-SCHEMA — is authorization enforced once for the whole schema, or written by hand in every resolver (and every field), where one omission is an unauthenticated read or write?",
    axes: [
      "INTROSPECTION — is it disabled in production? Disabled introspection is not authorization; the schema may be public elsewhere.",
      "FIELD-LEVEL AUTH — a type the user may query does not mean every field on it is theirs. The classic is a nested edge that returns another tenant's object.",
      "RESOLVER COVERAGE — list every resolver and check which has no guard. A missing one is invisible until you enumerate them.",
      "BATCH / ALIAS ABUSE — many aliases or a batch endpoint turn one request into thousands: rate limits and lockouts are per-request, not per-operation.",
      "DEPTH / COMPLEXITY — is there a depth or cost limit? A self-referential type without one is a free DoS.",
      "MUTATIONS — the write side gets less attention than queries and usually less testing. Same question, higher impact.",
    ],
  },
  websocket: {
    keyAxis:
      "HANDSHAKE AUTH, NOT MESSAGE AUTH — identity is checked once at `Upgrade`; does every later message and every channel/topic subscription check it again, for THIS object?",
    axes: [
      "AUTH SOURCE — cookie, query token, first message? A token in the URL lands in logs and Referer.",
      "ORIGIN CHECK — is the `Origin` header validated on the handshake? Without it, any page can open a socket as the victim (CSWSH).",
      "SUBSCRIBE AUTHORIZATION — can a connection subscribe to a channel it never authenticated for (a room id, a tenant id, a user id in the subscribe frame)?",
      "MESSAGE-LEVEL IDOR — is the object id in each frame checked against the session's identity, or trusted because the socket is authenticated?",
      "REPLAY / ORDERING — is a nonce or sequence required, or can a captured frame be re-sent?",
      "PRE-AUTH — many servers accept the socket before auth and authenticate on the first message; that window is the target.",
    ],
  },
  "archive-extraction": {
    keyAxis:
      "THE ENTRY NAME LEAVES THE TARGET DIRECTORY — is the extracted path joined and then checked, or checked and then joined (zip-slip / tar traversal / absolute path / symlink entry)?",
    axes: [
      "PATH CONSTRUCTION — `join(dest, entry.name)` with no normalisation: `../../etc/cron.d/x` writes outside the tree.",
      "ABSOLUTE PATHS / DRIVE LETTERS — `/etc/passwd`, `C:\\`, a UNC path: most extractors honour them if nobody strips them.",
      "SYMLINK AND HARDLINK ENTRIES — a tar entry that is a symlink followed by a write through it escapes the directory without any `..` at all.",
      "SEPARATOR NORMALISATION — Windows extractors given `..\\..\\`; a check that looks only for `/`.",
      "WHAT EXECUTES — does anything in the extraction directory later get parsed, included, or executed (a plugin dir, a template, a `.so`, an autoload path)?",
      "PRE-AUTH — file upload endpoints are usually the entry, and often the only thing in front of them is a login.",
    ],
  },
  "default-credentials": {
    keyAxis:
      "THE SHIPPED DEFAULT, STILL IN PLACE — the config, image, example profile or install script ships a password or key, and nothing forces a change on first use.",
    axes: [
      "WHERE THE DEFAULT LIVES — the config file, the image env, the install script, the example profile, the docs, the test fixture that reached production.",
      "IS IT ENFORCED OUT — does the app refuse to start with the default, force a change, or silently accept it?",
      "DEFAULT KEYS AND SALTS — a signing key, an encryption key, a JWT secret, a session salt: a shipped default there is an auth bypass with no password needed.",
      "DEFAULT OFF SWITCHES — a feature that defaults to open (registration, admin API, debug route, actuator, `permitAll`) and is only closed by an operator who never reads the release notes.",
      "EXAMPLE PROFILE IN PRODUCTION — `spring.profiles.active=dev`, `NODE_ENV` unset, docker-compose's demo admin left enabled.",
      "PRE-AUTH — this is the purest pre-auth class here: if the default is live, no account is needed at all.",
    ],
  },
  "cache-poisoning": {
    keyAxis:
      "UNKEYED INPUT DECIDES THE CACHED BODY — is any part of the response derived from a request header or parameter that is NOT part of the cache key (X-Forwarded-Host, X-Forwarded-Scheme, parameter order, a path normalisation difference)?",
    axes: [
      "IS THERE A CACHE — CDN, reverse proxy, framework page cache, `Cache-Control: public` on a response that varies. No cache, no poisoning.",
      "UNKEYED HEADERS — `X-Forwarded-Host`, `X-Host`, `X-Original-URL`, `X-Rewrite-URL`, `Forwarded`: reflected into a redirect, a canonical link, a script src, or an error page?",
      "CACHE KEY VS ROUTE — does the cache normalise a path the origin does not (`/a/../admin`, extra slashes, case, a trailing dot)? That is web cache deception, the mirror image.",
      "WHO GETS POISONED — is the poisoned URL one an authenticated user will load (the landing page, a login callback, a JS asset)?",
      "PURGE — does the response get cached long enough to outlive the victim's visit?",
      "PRE-AUTH — the poisoner needs no account; only a request that gets cached.",
    ],
  },
  "xpath-injection": {
    keyAxis:
      "STRING-BUILT XPATH — is the query concatenated with attacker input, and is the boolean or error difference observable?",
    axes: [
      "CONCATENATION — the username/password check, an id lookup, a document selector built with `+` or `format!`.",
      "ECHO — does a false predicate return a distinguishable page, an error, or only timing?",
      "AUTH BYPASS — `' or '1'='1`, and the XPath 1.0 trick `'] | //* | //*['` to read other nodes from the same document.",
      "DOCUMENT REACH — can the query read nodes the caller should not see (other users, config), or `document()` into a local file?",
      "PRE-AUTH — a login form is the usual entry, so it is pre-auth by definition.",
    ],
  },
  "format-string": {
    keyAxis:
      "THE ATTACKER'S STRING IS THE FORMAT — is user data passed as the format argument (`printf(buf)`, `sprintf(user, ...)`, `NSString stringWithFormat:user`) instead of `printf(\"%s\", buf)`?",
    axes: [
      "LOCATE THE SINK — a logging or error path that formats a message with the user's string as the template.",
      "READ — `%x`/`%s`/`%p` leak stack and memory; that alone is an info leak, and it is what defeats ASLR for the next step.",
      "WRITE — `%n` writes a controlled count to an attacker-chosen pointer, which is the step to code execution.",
      "POSITIONAL ARGUMENTS — `%7$s` and the ABI's register/stack split decide which offsets are readable.",
      "REACH — is the vulnerable path reachable without authentication (a request field that ends up in a log or an error message)?",
    ],
  },
  "integer-overflow": {
    keyAxis:
      "BOUNDS AFTER ARITHMETIC — is the length/offset checked before or after the add/multiply, and are both the allocation and the copy using the SAME variable?",
    axes: [
      "SIGNEDNESS — a signed length compared against a size_t bound, a negative offset accepted as an index.",
      "TRUNCATION — `int` → `short`/`byte`/`uint16`, or a large value narrowing on cast after validation.",
      "MULTIPLICATION — `count * size` for an allocation that overflows to a small number while the copy uses the real count.",
      "VALIDATION AND USE — is the validation reading one variable while the copy reads another (a length field updated between the two)?",
      "REACH — the value comes from a request length, a chunk size, a file header field.",
    ],
  },
  csrf: {
    keyAxis:
      "TOKEN OR NO TOKEN — is a per-session (ideally per-request) token verified, and is the endpoint even reachable in a shape a browser can mint cross-site (simple form post, cookie sent on a cross-site request)?",
    axes: [
      "METHOD — is a state-changing action reachable by GET (an image tag, a prefetch, a link a logged-in user clicks)?",
      "TOKEN BINDING — is the token tied to the session AND compared server-side, or only checked for presence? A token that is never validated is a hidden field.",
      "SAMESITE / COOKIE FLAGS — `SameSite=Lax` blocks cross-site POST but not a top-level GET navigation; `Secure`, `HttpOnly`, domain scope.",
      "EXEMPTED PATHS — login, password reset, JSON endpoints, file upload: each has its own filter chain and the exemption is where the token is missing.",
      "CORS INTERACTION — a permissive `Access-Control-Allow-Origin` with credentials turns the whole class into a same-origin read, no token needed.",
      "LOGIN CSRF — forcing a victim to log into the attacker's account (then the victim's data lands in the attacker's account) needs no token at all.",
    ],
  },
  "dependency-risk": {
    keyAxis:
      "THE EXACT VERSION THAT SHIPS, NOT THE NAME — which pinned version is in the lockfile/image, and is a CVE for THAT version reachable from a pre-auth path in THIS deployment?",
    axes: [
      "RESOLVED VERSION — read the lockfile, the vendored copy, or the installed package. The manifest's range is not what runs, and a `^` can resolve to a patched patch release.",
      "SHADED / VENDORED COPIES — a fat jar, a bundled `node_modules`, a static-linked library: the same component twice, at two versions, and the CVE may only apply to one.",
      "TRANSITIVE — the vulnerable package is a dependency of a dependency, and no tool lists it unless you ask the lockfile.",
      "IS IT ENABLED — the vulnerable feature/route/handler must be reachable and switched on in this configuration. A CVE in an unused module is not a finding.",
      "REACHABILITY FROM PRE-AUTH — does any unauthenticated route drive the vulnerable code path? That is the difference between a finding and a note.",
      "PATCH DIVERGENCE — the fix version, whether a backport exists in this distribution, and whether the operator can actually upgrade.",
    ],
  },
};

/**
 * The ladder for a class, or a generic fallback.
 *
 * A fallback rather than null: a class with no curated ladder still benefits from
 * being asked what it depends on. Returning null would make the absence of
 * knowledge look like the absence of a question.
 */
export function ladderFor(category: HypothesisCategory): Ladder {
  const curated = LADDERS[category];
  if (curated) return curated;
  return {
    keyAxis:
      "WHAT IT DEPENDS ON — what must hold for this to be exploitable, and has each of those been verified rather than assumed?",
    axes: [
      "WHAT IT DEPENDS ON — what must hold for this to be exploitable, and has each been verified?",
      "HOW FAR — what does the impact recorded above unlock next?",
      "WHERE ELSE — does the same root cause hold at other endpoints, handlers or callers?",
      "WHO REACHES IT — is there a path from an unauthenticated or more privileged position?",
    ],
  };
}


/** One-line summary for a tool response. */
export function ladderSummary(category: HypothesisCategory): string {
  const ladder = ladderFor(category);
  return `${ladder.axes.length} depth axes for ${category}; the decisive one is: ${ladder.keyAxis.split(" — ")[0]}`;
}
