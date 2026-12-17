# gleap-clerk

Zero-dependency Cloudflare Worker that exchanges verified **Clerk** session JWTs for signed **Gleap Customer Identity Tokens** (HS256 JWT with `kid` header).

Works with **any** Clerk + Gleap project (vanilla HTML/JS, Webflow, Astro, React, Next.js, Vue, or Framer / FramerClerk Self-hosted mode) and fits easily within Cloudflare Workers' free tier (~1 request per user per 7-day Gleap Signed Session).

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/alan-rep/gleap-clerk)

## How it works

1. Your site signs the user in with **Clerk** and obtains a Clerk session JWT (`clerk.session.getToken()`).
2. On sign-in (or account/organization switch), the frontend sends that Clerk JWT to your `gleap-clerk` Worker (`POST /gleap/identity-token`).
3. The Worker verifies the Clerk RS256 JWT against Clerk's JWKS (cached in isolate memory), extracts verified user/plan/organization claims, and mints a short-lived HS256 **Gleap Identity Token** (`alg: "HS256"`, `kid: GLEAP_IDENTITY_KEY_ID`).
4. Gleap verifies the token via `Gleap.setUserJwt(token)` and establishes a **Signed Session** (default 7 days). Subsequent page loads make **0 requests** to your Worker, and `Gleap.setUserJwtProvider(...)` renews automatically before expiry.

## Setup

### 1. Create a Gleap Customer Identity Key

In your **Gleap Dashboard → Settings → Security → Customer identity**, create an Identity Key and copy:

- **Key ID (`kid`)**
- **Secret**

See [Gleap Customer Identity docs](https://docs.gleap.ai/en/articles/709-customer-identity) for details (Signed Sessions last 7 days by default).

### 2. Deploy the Worker

Click **Deploy to Cloudflare** above to clone and deploy this zero-dependency Worker in one click. The Cloudflare setup page prompts for the **3 required values** (`CLERK_PUBLISHABLE_KEY`, `GLEAP_IDENTITY_KEY_ID`, and `GLEAP_IDENTITY_SECRET`) and pre-fills `ALLOWED_ORIGINS` with `*` so you can optionally restrict allowed domains right away.

Or deploy manually from the standalone repository root (or `gleap-clerk/` in FramerClerk) with Wrangler:

```sh
# Local tests (zero dependencies)
npm test

# Local development
cp .dev.vars.example .dev.vars
npx wrangler dev

# Deploy and configure secrets
npx wrangler deploy
npx wrangler secret put GLEAP_IDENTITY_KEY_ID
npx wrangler secret put GLEAP_IDENTITY_SECRET
```

#### Configuration (Deploy to Cloudflare)

| Name | Type | Default | Description |
| --- | --- | --- | --- |
| `GLEAP_IDENTITY_KEY_ID` | Secret | *(required)* | Key ID (`kid`) from Gleap **Settings → Security → Customer identity** |
| `GLEAP_IDENTITY_SECRET` | Secret | *(required)* | Secret from Gleap **Settings → Security → Customer identity** |
| `CLERK_PUBLISHABLE_KEY` | Variable | *(required)* | `pk_live_...` / `pk_test_...` from **Clerk Dashboard → API Keys** |
| `ALLOWED_ORIGINS` | Variable | `*` | Comma-separated allowed origins (e.g. `https://yourdomain.com,https://app.yourdomain.com`), or `*` to allow any origin |

#### Clerk session token claims (recommended)

This Worker never needs your `CLERK_SECRET_KEY` and makes **0 calls** to Clerk's API. To include user profile fields (`email`, `name`, `imageUrl`, and optionally `phone`) inside the signed Gleap JWT, add them in **Clerk Dashboard → Sessions → Customize session token**:

```json
{
    "email": "{{user.primary_email_address}}",
    "firstName": "{{user.first_name}}",
    "lastName": "{{user.last_name}}",
    "imageUrl": "{{user.image_url}}"
}
```

### 3. Frontend integration

#### Option 1 — Any website (HTML, Webflow, React, Next.js, Astro, Vue…)

1. If Gleap is not installed yet, follow the official [Gleap JavaScript SDK setup guide](https://docs.gleap.ai/en/articles/393-javascript-sdk-setup) and paste the snippet from your Gleap Dashboard into your `<head>`.
2. Paste this plug-and-play bridge `<script>` into your `<head>` and replace `WORKER_URL` with your deployed Worker URL:

```html
<script>
(() => {
    const WORKER_URL = "https://gleap-clerk.your-subdomain.workers.dev"
    const STORAGE_KEY = "gleap_clerk_signed_session"
    const REFRESH_MS = 6.5 * 24 * 60 * 60 * 1000 // Fallback TTL if Gleap.getIdentity() is unavailable

    let syncGen = 0
    let opChain = Promise.resolve()
    let inFlight = null
    let inFlightKey = null
    let lastUserId = null

    const enqueue = (task) => {
        const next = opChain.then(task, task)
        opChain = next.catch(() => {})
        return next
    }
    const readMarker = () => {
        try {
            return JSON.parse(localStorage.getItem(STORAGE_KEY) || "null")
        } catch {
            return null
        }
    }
    const writeMarker = (value) => {
        try {
            if (value) localStorage.setItem(STORAGE_KEY, JSON.stringify(value))
            else localStorage.removeItem(STORAGE_KEY)
        } catch {}
    }
    const decodeClaims = (token) => {
        try {
            const part = String(token || "").split(".")[1]
            if (!part) return {}
            const base64 = part.replace(/-/g, "+").replace(/_/g, "/")
            const bytes = Uint8Array.from(
                atob(base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), "=")),
                (c) => c.charCodeAt(0),
            )
            return JSON.parse(new TextDecoder().decode(bytes)) || {}
        } catch {
            return {}
        }
    }
    const getSessionKey = (clerk, claims = {}) => {
        const user = clerk?.user
        if (!clerk?.session || !user?.id) return null
        const orgId = claims.orgId || claims.org_id || claims.o?.id || clerk.organization?.id || ""
        const orgName =
            claims.orgName || claims.org_name || claims.o?.nam || clerk.organization?.name || ""
        const email =
            claims.userEmail || claims.email || user.primaryEmailAddress?.emailAddress || ""
        const phone =
            claims.userPhone || claims.phone || user.primaryPhoneNumber?.phoneNumber || ""
        const name =
            claims.name ||
            [claims.firstName, claims.lastName].filter(Boolean).join(" ") ||
            user.fullName ||
            [user.firstName, user.lastName].filter(Boolean).join(" ") ||
            ""
        const imageUrl = claims.imageUrl || user.imageUrl || ""
        const plan = typeof claims.pla === "string" ? claims.pla : ""
        const features = Array.isArray(claims.fea) ? claims.fea.join(",") : String(claims.fea || "")
        return [user.id, orgId, orgName, email, name, phone, imageUrl, plan, features].join("|")
    }
    const readGrantState = (gleap) => {
        if (typeof gleap?.getIdentity !== "function") return "unknown"
        try {
            return gleap.getIdentity()?.grant ? "active" : "absent"
        } catch {
            return "unknown"
        }
    }

    async function fetchGleapJwt(expectedKey, clerkToken) {
        if (!expectedKey || !clerkToken) return null
        if (inFlight && inFlightKey === expectedKey) return inFlight
        const request = (async () => {
            const res = await fetch(`${WORKER_URL.replace(/\/+$/, "")}/gleap/identity-token`, {
                method: "POST",
                // text/plain is CORS-safelisted (avoids an OPTIONS preflight request)
                headers: { "Content-Type": "text/plain" },
                body: JSON.stringify({ clerkToken }),
            })
            if (!res.ok) return null
            const { token } = await res.json()
            return token || null
        })()
        inFlight = request
        inFlightKey = expectedKey
        return request.finally(() => {
            if (inFlight === request) {
                inFlight = null
                inFlightKey = null
            }
        })
    }

    async function syncIdentity(clerk) {
        const gleap = window.Gleap
        if (!gleap) return

        const gen = ++syncGen
        const baseKey = getSessionKey(clerk)

        if (!baseKey) {
            await enqueue(async () => {
                if (gen !== syncGen) return
                if (lastUserId || readMarker()) {
                    lastUserId = null
                    writeMarker(null)
                    await Promise.resolve(gleap.clearIdentity())
                }
            })
            return
        }

        let clerkToken = null
        try {
            clerkToken = await clerk.session.getToken()
        } catch {
            return // Keep existing Gleap Signed Session on transient Clerk network errors
        }
        if (!clerkToken || gen !== syncGen || getSessionKey(clerk) !== baseKey) return

        const userId = clerk.user.id
        const sessionKey = getSessionKey(clerk, decodeClaims(clerkToken))
        const marker = readMarker()
        const grantState = readGrantState(gleap)
        const markerUsable =
            marker?.key === sessionKey &&
            (grantState === "active" ||
                (grantState === "unknown" && Date.now() - marker.ts < REFRESH_MS))
        if (markerUsable) {
            lastUserId = userId
            return
        }

        const token = await fetchGleapJwt(sessionKey, clerkToken)
        if (!token || gen !== syncGen || getSessionKey(clerk) !== baseKey) return

        await enqueue(async () => {
            if (gen !== syncGen || getSessionKey(clerk) !== baseKey) return
            if (lastUserId && lastUserId !== userId) {
                await Promise.resolve(gleap.clearIdentity())
                if (gen !== syncGen || getSessionKey(clerk) !== baseKey) return
            }
            await Promise.resolve(gleap.setUserJwt(token))
            if (gen !== syncGen || getSessionKey(clerk) !== baseKey) return
            lastUserId = userId
            writeMarker({ key: sessionKey, ts: Date.now() })
        })
    }

    function connect(clerk) {
        if (window.Gleap) {
            window.Gleap.setUserJwtProvider(async () => {
                const gen = syncGen
                const baseKey = getSessionKey(window.Clerk)
                if (!baseKey) return null
                const clerkToken = await window.Clerk.session.getToken().catch(() => null)
                if (!clerkToken || gen !== syncGen || getSessionKey(window.Clerk) !== baseKey) {
                    return null
                }
                const sessionKey = getSessionKey(window.Clerk, decodeClaims(clerkToken))
                const token = await fetchGleapJwt(sessionKey, clerkToken)
                if (!token || gen !== syncGen || getSessionKey(window.Clerk) !== baseKey) {
                    return null
                }
                return enqueue(() => {
                    if (gen !== syncGen || getSessionKey(window.Clerk) !== baseKey) return null
                    writeMarker({ key: sessionKey, ts: Date.now() })
                    return token
                })
            })
        }
        clerk.addListener(() => {
            syncIdentity(clerk).catch(() => {})
        })
        syncIdentity(clerk).catch(() => {})
    }

    // Wait for Clerk to finish loading without interfering with your site's Clerk.load()
    const startedAt = Date.now()
    const waitForClerk = () => {
        if (window.Clerk?.loaded) {
            connect(window.Clerk)
        } else if (Date.now() - startedAt < 20000) {
            setTimeout(waitForClerk, 150)
        }
    }
    waitForClerk()
})()
</script>
```

#### Option 2 — Framer / FramerClerk (Self-hosted mode)

No custom script needed — FramerClerk handles the Gleap bridge automatically. In the FramerClerk plugin (**Setup → Gleap identity tokens**), switch to **Self-hosted** and paste your deployed Worker URL.

## Keeping your Worker up to date

Because **Deploy to Cloudflare** clones this repository into your GitHub account (rather than creating a GitHub fork), your deployed repository includes a built-in **Sync with upstream (`gleap-clerk`)** GitHub Action (`.github/workflows/sync-upstream.yml`):

- **Automatic weekly check** (Mondays at 07:00 UTC) and **manual 1-click sync** via **Actions → Sync with upstream (gleap-clerk) → Run workflow**.
- Updates the Worker code and tests from `alan-rep/gleap-clerk` while **preserving your `wrangler.jsonc` `name`, `CLERK_PUBLISHABLE_KEY`, `ALLOWED_ORIGINS`, and Cloudflare secrets**.
- Opens a Pull Request (or pushes the `sync/upstream` branch with a 1-click PR link if GitHub Actions PR creation is disabled in **Settings → Actions → General**). Merging the PR automatically redeploys your Worker via Cloudflare Workers Builds.

## API

- `GET /health` → `{ "ok": true, "service": "gleap-clerk" }`
- `POST /` or `POST /gleap/identity-token`
  - Body (`text/plain` or `application/json`): `{ "clerkToken": "<jwt>" }` (or `Authorization: Bearer <jwt>`)
  - Response: `{ "userId": "user_...", "token": "<gleap-hs256-jwt>", "expiresAt": "..." }`

## License

MIT
