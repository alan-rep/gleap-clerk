import test from "node:test"
import assert from "node:assert/strict"
import worker, { isOriginAllowed, mintGleapIdentityJwt, resolveClerkIssuer } from "../src/index.js"

function base64UrlEncode(input) {
    const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input
    let bin = ""
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
    return btoa(bin).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_")
}

function decodeJwtPart(part) {
    let padded = part.replace(/-/g, "+").replace(/_/g, "/")
    while (padded.length % 4) padded += "="
    return JSON.parse(atob(padded))
}

async function createRsaKeyPairAndSignJwt(payload, kid = "clerk_kid_1") {
    const keyPair = await crypto.subtle.generateKey(
        {
            name: "RSASSA-PKCS1-v1_5",
            modulusLength: 2048,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256",
        },
        true,
        ["sign", "verify"],
    )
    const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey)
    publicJwk.kid = kid
    publicJwk.use = "sig"
    publicJwk.alg = "RS256"

    const headerB64 = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT", kid }))
    const payloadB64 = base64UrlEncode(JSON.stringify(payload))
    const signingInput = `${headerB64}.${payloadB64}`
    const sig = await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        keyPair.privateKey,
        new TextEncoder().encode(signingInput),
    )
    return {
        jwt: `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`,
        jwks: { keys: [publicJwk] },
    }
}

test("resolveClerkIssuer decodes Clerk publishable keys", () => {
    const testPk = `pk_test_${btoa("example.clerk.accounts.dev$")}`
    const livePk = `pk_live_${btoa("clerk.example.com$")}`
    assert.equal(
        resolveClerkIssuer({ CLERK_PUBLISHABLE_KEY: testPk }),
        "https://example.clerk.accounts.dev",
    )
    assert.equal(resolveClerkIssuer({ CLERK_PUBLISHABLE_KEY: livePk }), "https://clerk.example.com")
    assert.equal(resolveClerkIssuer({ CLERK_ISSUER: "https://clerk.custom.dev/" }), "")
    assert.equal(resolveClerkIssuer({ CLERK_PUBLISHABLE_KEY: "invalid" }), "")
})

test("isOriginAllowed enforces default wildcard and comma-separated allowlists", () => {
    assert.equal(isOriginAllowed("https://any.site", undefined), "*")
    assert.equal(isOriginAllowed("https://any.site", "*"), "*")
    assert.equal(
        isOriginAllowed("https://app.example.com", "https://example.com, https://app.example.com/"),
        "https://app.example.com",
    )
    assert.equal(isOriginAllowed("https://evil.com", "https://example.com"), null)
})

test("GET /health returns ok", async () => {
    const res = await worker.fetch(new Request("https://gleap-clerk.workers.dev/health"), {})
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.deepEqual(body, { ok: true, service: "gleap-clerk" })
})

test("POST /gleap/identity-token verifies Clerk JWT and mints HS256 Gleap JWT with kid", async () => {
    const issuer = "https://gleap-test.clerk.accounts.dev"
    const now = Math.floor(Date.now() / 1000)
    const { jwt: clerkToken, jwks } = await createRsaKeyPairAndSignJwt({
        sub: "user_123",
        iss: issuer,
        exp: now + 300,
        userEmail: "ada@example.com",
        firstName: "Ada",
        lastName: "Lovelace",
        pla: "o:pro_plan",
        fea: "o:standard_access,o:protected_cms_access",
        orgId: "org_42",
        orgName: "Analytical Engines",
    })

    const originalFetch = globalThis.fetch
    globalThis.fetch = async (url) => {
        if (String(url) === `${issuer}/.well-known/jwks.json`) {
            return new Response(JSON.stringify(jwks), {
                status: 200,
                headers: { "Content-Type": "application/json" },
            })
        }
        throw new Error(`Unexpected fetch: ${url}`)
    }

    try {
        const secret = "gleap_super_secret_key"
        const keyId = "gleap_kid_99"
        const res = await worker.fetch(
            new Request("https://gleap-clerk.workers.dev/gleap/identity-token", {
                method: "POST",
                headers: { "Content-Type": "text/plain", Origin: "https://app.example.com" },
                body: JSON.stringify({ clerkToken }),
            }),
            {
                CLERK_PUBLISHABLE_KEY: `pk_test_${btoa("gleap-test.clerk.accounts.dev$")}`,
                GLEAP_IDENTITY_KEY_ID: keyId,
                GLEAP_IDENTITY_SECRET: secret,
                ALLOWED_ORIGINS: "https://app.example.com",
            },
        )
        assert.equal(res.status, 200)
        assert.equal(res.headers.get("Access-Control-Allow-Origin"), "https://app.example.com")
        assert.equal(res.headers.get("Cache-Control"), "no-store")

        const body = await res.json()
        assert.equal(body.userId, "user_123")
        assert.equal(typeof body.token, "string")

        const [hdrPart, payPart, sigPart] = body.token.split(".")
        const header = decodeJwtPart(hdrPart)
        const payload = decodeJwtPart(payPart)
        assert.deepEqual(header, { alg: "HS256", typ: "JWT", kid: keyId })
        assert.equal(payload.userId, "user_123")
        assert.equal(payload.email, "ada@example.com")
        assert.equal(payload.name, "Ada Lovelace")
        assert.equal(payload.plan, "pro_plan")
        assert.deepEqual(payload.company, { id: "org_42", name: "Analytical Engines" })
        assert.equal(payload.customData.clerkFeatures, "standard_access,protected_cms_access")
        assert.equal(payload.exp - payload.iat, 1800)

        const hmacKey = await crypto.subtle.importKey(
            "raw",
            new TextEncoder().encode(secret),
            { name: "HMAC", hash: "SHA-256" },
            false,
            ["verify"],
        )
        let sigPadded = sigPart.replace(/-/g, "+").replace(/_/g, "/")
        while (sigPadded.length % 4) sigPadded += "="
        const sigBytes = Uint8Array.from(atob(sigPadded), (c) => c.charCodeAt(0))
        const valid = await crypto.subtle.verify(
            "HMAC",
            hmacKey,
            sigBytes,
            new TextEncoder().encode(`${hdrPart}.${payPart}`),
        )
        assert.equal(valid, true)
    } finally {
        globalThis.fetch = originalFetch
    }
})

test("mintGleapIdentityJwt rejects incomplete inputs", async () => {
    await assert.rejects(() => mintGleapIdentityJwt({}, "secret", "kid_1"))
})

test("POST /gleap/identity-token rejects oversized request bodies with 413", async () => {
    const env = {
        CLERK_PUBLISHABLE_KEY: `pk_test_${btoa("gleap-test.clerk.accounts.dev$")}`,
        GLEAP_IDENTITY_KEY_ID: "gleap_kid_99",
        GLEAP_IDENTITY_SECRET: "gleap_super_secret_key",
        ALLOWED_ORIGINS: "https://app.example.com",
    }

    // 1) Oversized string body (> 16 KiB)
    const largeRes = await worker.fetch(
        new Request("https://gleap-clerk.workers.dev/gleap/identity-token", {
            method: "POST",
            headers: { "Content-Type": "text/plain", Origin: "https://app.example.com" },
            body: JSON.stringify({ clerkToken: "x".repeat(20_000) }),
        }),
        env,
    )
    assert.equal(largeRes.status, 413)
    assert.equal(largeRes.headers.get("Access-Control-Allow-Origin"), "https://app.example.com")

    // 2) Streaming body without Content-Length that exceeds 16 KiB
    let pulledChunks = 0
    const oversizedStream = new ReadableStream({
        pull(controller) {
            pulledChunks++
            controller.enqueue(new Uint8Array(4096).fill(97))
            if (pulledChunks >= 20) controller.close()
        },
    })
    const streamRes = await worker.fetch(
        new Request("https://gleap-clerk.workers.dev/gleap/identity-token", {
            method: "POST",
            headers: { "Content-Type": "text/plain", Origin: "https://app.example.com" },
            body: oversizedStream,
            duplex: "half",
        }),
        env,
    )
    assert.equal(streamRes.status, 413)
    assert.ok(pulledChunks < 20, "stream should be cancelled early once limit is exceeded")
})
