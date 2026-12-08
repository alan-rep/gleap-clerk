const JWKS_CACHE_TTL_MS = 10 * 60 * 1000
const jwksCache = new Map()

function base64UrlEncodeBytes(bytes) {
    let bin = ""
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
    return btoa(bin).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_")
}

function base64UrlEncodeJson(obj) {
    return base64UrlEncodeBytes(new TextEncoder().encode(JSON.stringify(obj)))
}

function base64UrlDecodeToBytes(str) {
    let padded = str.replace(/-/g, "+").replace(/_/g, "/")
    while (padded.length % 4) padded += "="
    const bin = atob(padded)
    const bytes = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
    return bytes
}

function base64UrlDecodeJson(str) {
    return JSON.parse(new TextDecoder().decode(base64UrlDecodeToBytes(str)))
}

export function resolveClerkIssuer(env) {
    const explicit = typeof env?.CLERK_ISSUER === "string" ? env.CLERK_ISSUER.trim() : ""
    if (explicit) return explicit.replace(/\/+$/, "")

    const pk =
        typeof env?.CLERK_PUBLISHABLE_KEY === "string" ? env.CLERK_PUBLISHABLE_KEY.trim() : ""
    if (!/^pk_(test|live)_/.test(pk)) return ""
    const encoded = pk.split("_")[2]
    if (!encoded) return ""
    try {
        let padded = encoded.replace(/-/g, "+").replace(/_/g, "/")
        while (padded.length % 4) padded += "="
        const decoded = atob(padded)
        const domain = decoded.endsWith("$") ? decoded.slice(0, -1) : decoded
        return domain && domain.includes(".") ? `https://${domain}` : ""
    } catch {
        return ""
    }
}

export function isOriginAllowed(origin, allowedOriginsEnv) {
    const raw = typeof allowedOriginsEnv === "string" ? allowedOriginsEnv.trim() : "*"
    if (!raw || raw === "*") return "*"
    if (!origin) return null
    const list = raw
        .split(",")
        .map((item) => item.trim().replace(/\/+$/, ""))
        .filter(Boolean)
    const normalized = origin.trim().replace(/\/+$/, "")
    return list.includes(normalized) ? normalized : null
}

function corsHeaders(allowOrigin) {
    return {
        "Access-Control-Allow-Origin": allowOrigin || "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
        ...(allowOrigin && allowOrigin !== "*" ? { Vary: "Origin" } : {}),
    }
}

function jsonResponse(data, status = 200, allowOrigin = "*") {
    return new Response(JSON.stringify(data), {
        status,
        headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            ...corsHeaders(allowOrigin),
        },
    })
}

async function fetchJwks(issuer, forceRefresh = false) {
    const jwksUrl = `${issuer}/.well-known/jwks.json`
    const now = Date.now()
    const cached = jwksCache.get(jwksUrl)
    if (!forceRefresh && cached && now - cached.fetchedAt < JWKS_CACHE_TTL_MS) {
        return cached.keys
    }
    const resp = await fetch(jwksUrl)
    if (!resp.ok) throw new Error(`JWKS fetch failed (${resp.status})`)
    const data = await resp.json()
    const keys = Array.isArray(data?.keys) ? data.keys : []
    jwksCache.set(jwksUrl, { keys, fetchedAt: now })
    return keys
}

export async function verifyClerkJwt(token, issuer) {
    const parts = String(token || "").split(".")
    if (parts.length !== 3) throw new Error("Invalid JWT format")

    const header = base64UrlDecodeJson(parts[0])
    const payload = base64UrlDecodeJson(parts[1])
    if (header.alg !== "RS256") throw new Error("Unsupported JWT algorithm")

    const now = Math.floor(Date.now() / 1000)
    if (typeof payload.exp !== "number" || payload.exp <= now) throw new Error("JWT expired")
    if (typeof payload.nbf === "number" && payload.nbf > now + 5) {
        throw new Error("JWT not yet valid")
    }
    if (typeof payload.iss === "string" && payload.iss.replace(/\/+$/, "") !== issuer) {
        throw new Error("Invalid JWT issuer")
    }

    let keys = await fetchJwks(issuer, false)
    let jwk = header.kid ? keys.find((k) => k.kid === header.kid) : keys[0]
    if (!jwk) {
        keys = await fetchJwks(issuer, true)
        jwk = header.kid ? keys.find((k) => k.kid === header.kid) : keys[0]
    }
    if (!jwk) throw new Error("Matching JWKS key not found")

    const cryptoKey = await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
    )
    const sigBytes = base64UrlDecodeToBytes(parts[2])
    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, sigBytes, signingInput)
    if (!valid) throw new Error("Invalid JWT signature")

    return payload
}

function sanitizeSlug(value) {
    if (typeof value !== "string") return null
    const cleaned = value
        .trim()
        .replace(/^[ou]:/i, "")
        .trim()
    return cleaned || null
}

function buildPayloadFromClaims(claims) {
    const userId = typeof claims?.sub === "string" ? claims.sub.trim() : ""
    if (!userId) return null
    const payload = { userId }

    const email =
        (typeof claims.userEmail === "string" && claims.userEmail.trim()) ||
        (typeof claims.email === "string" && claims.email.trim()) ||
        null
    if (email) payload.email = email

    const name =
        (typeof claims.name === "string" && claims.name.trim()) ||
        [claims.firstName, claims.lastName]
            .filter((part) => typeof part === "string" && part.trim())
            .map((part) => part.trim())
            .join(" ") ||
        null
    if (name) payload.name = name

    const phone =
        (typeof claims.userPhone === "string" && claims.userPhone.trim()) ||
        (typeof claims.phone === "string" && claims.phone.trim()) ||
        null
    if (phone) payload.phone = phone

    const plan = sanitizeSlug(claims.pla)
    if (plan) payload.plan = plan

    const orgId =
        (typeof claims.orgId === "string" && claims.orgId.trim()) ||
        (typeof claims.org_id === "string" && claims.org_id.trim()) ||
        (typeof claims.o?.id === "string" && claims.o.id.trim()) ||
        null
    const orgName =
        (typeof claims.orgName === "string" && claims.orgName.trim()) ||
        (typeof claims.org_name === "string" && claims.org_name.trim()) ||
        (typeof claims.o?.nam === "string" && claims.o.nam.trim()) ||
        null
    if (orgId && orgName) payload.company = { id: orgId, name: orgName }

    const customData = {}
    const imageUrl =
        typeof claims.imageUrl === "string" && claims.imageUrl.trim()
            ? claims.imageUrl.trim()
            : null
    if (imageUrl) customData.imageUrl = imageUrl

    const rawFeatures = Array.isArray(claims.fea)
        ? claims.fea
        : typeof claims.fea === "string"
          ? claims.fea.split(",")
          : []
    const features = Array.from(new Set(rawFeatures.map(sanitizeSlug).filter(Boolean)))
    if (features.length) customData.clerkFeatures = features.join(",")
    if (Object.keys(customData).length) payload.customData = customData

    return payload
}

async function enrichPayloadFromClerkApi(payload, clerkSecretKey) {
    if (!clerkSecretKey || (payload.email && payload.name)) return payload
    try {
        const res = await fetch(
            `https://api.clerk.com/v1/users/${encodeURIComponent(payload.userId)}`,
            {
                headers: { Authorization: `Bearer ${clerkSecretKey}` },
            },
        )
        if (!res.ok) return payload
        const user = await res.json()
        const enriched = { ...payload }
        if (!enriched.email) {
            const primaryEmail = user.email_addresses?.find(
                (item) => item.id === user.primary_email_address_id,
            )
            if (primaryEmail?.email_address) enriched.email = primaryEmail.email_address
        }
        if (!enriched.name) {
            const name = [user.first_name, user.last_name]
                .filter((part) => typeof part === "string" && part.trim())
                .map((part) => part.trim())
                .join(" ")
            if (name) enriched.name = name
        }
        if (!enriched.phone) {
            const primaryPhone = user.phone_numbers?.find(
                (item) => item.id === user.primary_phone_number_id,
            )
            if (primaryPhone?.phone_number) enriched.phone = primaryPhone.phone_number
        }
        if (user.image_url && !enriched.customData?.imageUrl) {
            enriched.customData = { ...(enriched.customData ?? {}), imageUrl: user.image_url }
        }
        return enriched
    } catch {
        return payload
    }
}

export async function mintGleapIdentityJwt(payload, secret, keyId, ttlSeconds = 1800) {
    if (!payload?.userId || !secret || !keyId) {
        throw new Error("Missing required Gleap JWT inputs")
    }
    const clampedTtl = Math.max(60, Math.min(3600, Number(ttlSeconds) || 1800))
    const now = Math.floor(Date.now() / 1000)
    const exp = now + clampedTtl
    const header = { alg: "HS256", typ: "JWT", kid: keyId }
    const fullPayload = { ...payload, iat: now, exp }
    const signingInput = `${base64UrlEncodeJson(header)}.${base64UrlEncodeJson(fullPayload)}`

    const key = await crypto.subtle.importKey(
        "raw",
        new TextEncoder().encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
    )
    const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(signingInput))
    return {
        token: `${signingInput}.${base64UrlEncodeBytes(new Uint8Array(sig))}`,
        expiresAt: new Date(exp * 1000).toISOString(),
    }
}

const MAX_TOKEN_BODY_BYTES = 16_384

async function readBoundedRequestText(request, maxBytes) {
    const contentLength = Number(request.headers.get("Content-Length"))
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
        throw Object.assign(new Error("Request body too large"), { status: 413 })
    }
    if (!request.body || typeof request.body.getReader !== "function") {
        const text = await request.text()
        if (new TextEncoder().encode(text).byteLength > maxBytes) {
            throw Object.assign(new Error("Request body too large"), { status: 413 })
        }
        return text
    }
    const reader = request.body.getReader()
    const chunks = []
    let totalBytes = 0
    try {
        while (true) {
            const { done, value } = await reader.read()
            if (done) break
            if (!value) continue
            totalBytes += value.byteLength
            if (totalBytes > maxBytes) {
                try {
                    await reader.cancel()
                } catch {
                    // Ignore cancellation errors after rejecting oversized payloads.
                }
                throw Object.assign(new Error("Request body too large"), { status: 413 })
            }
            chunks.push(value)
        }
    } finally {
        reader.releaseLock()
    }
    const combined = new Uint8Array(totalBytes)
    let offset = 0
    for (const chunk of chunks) {
        combined.set(chunk, offset)
        offset += chunk.byteLength
    }
    return new TextDecoder().decode(combined)
}

export default {
    async fetch(request, env) {
        const url = new URL(request.url)
        const origin = request.headers.get("Origin")
        const allowOrigin = isOriginAllowed(origin, env?.ALLOWED_ORIGINS)

        if (request.method === "OPTIONS") {
            if (!allowOrigin) return new Response(null, { status: 403 })
            return new Response(null, { status: 204, headers: corsHeaders(allowOrigin) })
        }

        if (!allowOrigin) {
            return jsonResponse({ error: "Origin not allowed" }, 403, "*")
        }

        if (request.method === "GET" && (url.pathname === "/health" || url.pathname === "/")) {
            return jsonResponse({ ok: true, service: "gleap-clerk" }, 200, allowOrigin)
        }

        if (
            request.method === "POST" &&
            (url.pathname === "/" || url.pathname === "/gleap/identity-token")
        ) {
            const issuer = resolveClerkIssuer(env)
            const keyId =
                typeof env?.GLEAP_IDENTITY_KEY_ID === "string"
                    ? env.GLEAP_IDENTITY_KEY_ID.trim()
                    : ""
            const secret =
                typeof env?.GLEAP_IDENTITY_SECRET === "string"
                    ? env.GLEAP_IDENTITY_SECRET.trim()
                    : ""
            if (!issuer || !keyId || !secret) {
                return jsonResponse(
                    { error: "Worker is missing Clerk or Gleap Identity Key configuration" },
                    503,
                    allowOrigin,
                )
            }

            let clerkToken = ""
            const authHeader = request.headers.get("Authorization") || ""
            if (/^Bearer\s+/i.test(authHeader)) {
                clerkToken = authHeader.replace(/^Bearer\s+/i, "").trim()
                if (clerkToken.length > MAX_TOKEN_BODY_BYTES) {
                    return jsonResponse({ error: "Request body too large" }, 413, allowOrigin)
                }
            } else {
                try {
                    const rawBody = await readBoundedRequestText(request, MAX_TOKEN_BODY_BYTES)
                    const body = JSON.parse(rawBody)
                    clerkToken = typeof body?.clerkToken === "string" ? body.clerkToken.trim() : ""
                } catch (error) {
                    if (error?.status === 413) {
                        return jsonResponse({ error: "Request body too large" }, 413, allowOrigin)
                    }
                    return jsonResponse({ error: "Invalid JSON body" }, 400, allowOrigin)
                }
            }
            if (!clerkToken) {
                return jsonResponse({ error: "Missing Clerk token" }, 401, allowOrigin)
            }

            let claims
            try {
                claims = await verifyClerkJwt(clerkToken, issuer)
            } catch {
                return jsonResponse({ error: "Unauthorized" }, 401, allowOrigin)
            }

            const basePayload = buildPayloadFromClaims(claims)
            if (!basePayload) {
                return jsonResponse({ error: "Unauthorized" }, 401, allowOrigin)
            }

            const payload = await enrichPayloadFromClerkApi(basePayload, env?.CLERK_SECRET_KEY)
            const { token, expiresAt } = await mintGleapIdentityJwt(
                payload,
                secret,
                keyId,
                env?.TOKEN_TTL_SECONDS,
            )
            return jsonResponse({ userId: payload.userId, token, expiresAt }, 200, allowOrigin)
        }

        return jsonResponse({ error: "Not found" }, 404, allowOrigin)
    },
}
