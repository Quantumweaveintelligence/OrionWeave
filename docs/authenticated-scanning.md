# Phase 1 Design: Authenticated Scanning

Status: Decided in Phase 1 (implementation in Phase 4).

## 1. Credential Storage
- Engagement credentials (username/password, API keys, client-provided test tokens) are stored in the platform's secrets store, envelope-encrypted per engagement using a KMS/KEK-wrapped DEK.
- Tool containers **never** mount the secrets store or receive raw long-lived credentials on the CLI.
- Credentials are never written to `context.md`, tool logs, or unredacted evidence views.

## 2. Login Recording & Session Acquisition
- Before an authenticated scan runs, a dedicated short-lived **auth runner** (Playwright or HTTP login script) executes the client's login flow against the named `in_scope.login_endpoint` (the only endpoint permitted to receive `POST` in safe tiers).
- The auth runner captures session cookies or bearer tokens in memory and passes them to the job's **session manager** (never persisted unencrypted).

## 3. Session Handling & Proxy Injection
- The per-job transparent proxy injects or refreshes session headers/cookies for authenticated tool runs, keeping raw tokens out of tool command lines.
- If a target returns `401 Unauthorized` or `403 Forbidden` across baseline probes, the session manager triggers a single re-authentication cycle; repeated failures pause the authenticated job and alert the tester.
- Proxy audit logs and `Observation` evidence redact `Authorization`, `Cookie`, `Set-Cookie`, and query-string secrets at capture; raw unredacted evidence is encrypted separately for authorized validator reproduction.

## 4. Test Users per Role (BOLA / BFLA)
- Each authenticated engagement provisions isolated test accounts per role:
  - `user_a` (standard user)
  - `user_b` (second standard user in a different tenant/org for BOLA/IDOR checks)
  - `admin` (optional, only if explicitly in scope for privilege-escalation checks)
- Client-supplied `out_of_scope.dangerous_urls` (e.g., `/logout`, `/delete*`, `/unsubscribe`) are strictly blocked by the proxy in every tier, including authenticated crawls, to prevent session invalidation or state mutation via GET.
