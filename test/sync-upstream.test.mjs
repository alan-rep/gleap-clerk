import test from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { mergeWranglerConfig, parseJsonc, syncFromUpstream } from "../scripts/sync-upstream.mjs"

test("parseJsonc handles comments, URLs inside strings, and trailing commas", () => {
    const parsed = parseJsonc(`{
        // Line comment
        "name": "my-gleap-clerk",
        /* Block comment */
        "vars": {
            "ALLOWED_ORIGINS": "https://example.com,https://app.example.com",
        },
    }`)
    assert.deepEqual(parsed, {
        name: "my-gleap-clerk",
        vars: {
            ALLOWED_ORIGINS: "https://example.com,https://app.example.com",
        },
    })
})

test("mergeWranglerConfig preserves user values and adds new upstream defaults", () => {
    const upstream = {
        name: "gleap-clerk",
        main: "src/index.js",
        compatibility_date: "2025-06-01",
        vars: {
            CLERK_PUBLISHABLE_KEY: "",
            ALLOWED_ORIGINS: "*",
            NEW_UPSTREAM_FLAG: "enabled",
        },
    }
    const local = {
        name: "custom-worker-name",
        main: "src/index.js",
        compatibility_date: "2024-12-01",
        observability: { enabled: true },
        vars: {
            CLERK_PUBLISHABLE_KEY: "pk_live_customer_key",
            ALLOWED_ORIGINS: "https://mysite.com",
        },
    }

    const merged = mergeWranglerConfig(upstream, local)
    assert.deepEqual(merged, {
        name: "custom-worker-name",
        main: "src/index.js",
        compatibility_date: "2025-06-01",
        observability: { enabled: true },
        vars: {
            CLERK_PUBLISHABLE_KEY: "pk_live_customer_key",
            ALLOWED_ORIGINS: "https://mysite.com",
            NEW_UPSTREAM_FLAG: "enabled",
        },
    })
})

test("mergeWranglerConfig does not downgrade a newer local compatibility_date", () => {
    const merged = mergeWranglerConfig(
        { name: "gleap-clerk", main: "src/index.js", compatibility_date: "2024-12-01", vars: {} },
        { name: "mine", main: "src/index.js", compatibility_date: "2026-01-01", vars: {} },
    )
    assert.equal(merged.compatibility_date, "2026-01-01")
})

test("syncFromUpstream updates code while preserving user wrangler.jsonc, .dev.vars, and .github", () => {
    const root = mkdtempSync(join(tmpdir(), "gleap-clerk-sync-"))
    const upstreamDir = join(root, "upstream")
    const targetDir = join(root, "target")

    try {
        mkdirSync(join(upstreamDir, "src"), { recursive: true })
        mkdirSync(join(upstreamDir, "test"), { recursive: true })
        mkdirSync(join(upstreamDir, "scripts"), { recursive: true })
        mkdirSync(join(upstreamDir, ".github", "workflows"), { recursive: true })

        writeFileSync(join(upstreamDir, "src", "index.js"), "// updated worker v2\n")
        writeFileSync(join(upstreamDir, "test", "index.test.mjs"), "// updated test\n")
        writeFileSync(join(upstreamDir, "scripts", "sync-upstream.mjs"), "// updated script\n")
        writeFileSync(
            join(upstreamDir, "package.json"),
            '{"name":"gleap-clerk","version":"2.0.0"}\n',
        )
        writeFileSync(join(upstreamDir, "README.md"), "# Updated README\n")
        writeFileSync(
            join(upstreamDir, ".github", "workflows", "sync-upstream.yml"),
            "name: Modified Upstream Workflow\n",
        )
        writeFileSync(
            join(upstreamDir, "wrangler.jsonc"),
            `{
    "name": "gleap-clerk",
    "main": "src/index.js",
    "compatibility_date": "2024-12-01",
    "vars": {
        "CLERK_PUBLISHABLE_KEY": "",
        "ALLOWED_ORIGINS": "*",
    },
}\n`,
        )

        mkdirSync(join(targetDir, "src"), { recursive: true })
        mkdirSync(join(targetDir, ".github", "workflows"), { recursive: true })
        writeFileSync(join(targetDir, "src", "index.js"), "// old worker v1\n")
        writeFileSync(join(targetDir, "src", "obsolete.js"), "// should be removed\n")
        writeFileSync(join(targetDir, ".dev.vars"), "GLEAP_IDENTITY_SECRET=super-secret\n")
        writeFileSync(
            join(targetDir, ".github", "workflows", "sync-upstream.yml"),
            "name: User Existing Workflow\n",
        )
        const originalTargetWrangler = `{
    // User comment preserved when nothing in wrangler.jsonc changed semantically
    "name": "my-company-gleap",
    "main": "src/index.js",
    "compatibility_date": "2024-12-01",
    "vars": {
        "CLERK_PUBLISHABLE_KEY": "pk_live_abc",
        "ALLOWED_ORIGINS": "https://company.com",
    },
}\n`
        writeFileSync(join(targetDir, "wrangler.jsonc"), originalTargetWrangler)

        const firstResult = syncFromUpstream(upstreamDir, targetDir)
        assert.equal(firstResult.wranglerStatus, "unchanged")
        assert.equal(
            readFileSync(join(targetDir, "src", "index.js"), "utf8"),
            "// updated worker v2\n",
        )
        assert.equal(existsSync(join(targetDir, "src", "obsolete.js")), false)
        assert.equal(
            readFileSync(join(targetDir, ".dev.vars"), "utf8"),
            "GLEAP_IDENTITY_SECRET=super-secret\n",
        )
        assert.equal(
            readFileSync(join(targetDir, ".github", "workflows", "sync-upstream.yml"), "utf8"),
            "name: User Existing Workflow\n",
        )
        assert.equal(
            readFileSync(join(targetDir, "wrangler.jsonc"), "utf8"),
            originalTargetWrangler,
        )

        // Now upstream adds a new var: wrangler.jsonc should merge while preserving user vars
        writeFileSync(
            join(upstreamDir, "wrangler.jsonc"),
            `{
    "name": "gleap-clerk",
    "main": "src/index.js",
    "compatibility_date": "2025-01-01",
    "vars": {
        "CLERK_PUBLISHABLE_KEY": "",
        "ALLOWED_ORIGINS": "*",
        "TOKEN_TTL_SECONDS": "1800",
    },
}\n`,
        )
        const secondResult = syncFromUpstream(upstreamDir, targetDir)
        assert.equal(secondResult.wranglerStatus, "merged")
        const mergedWrangler = JSON.parse(readFileSync(join(targetDir, "wrangler.jsonc"), "utf8"))
        assert.deepEqual(mergedWrangler, {
            name: "my-company-gleap",
            main: "src/index.js",
            compatibility_date: "2025-01-01",
            vars: {
                CLERK_PUBLISHABLE_KEY: "pk_live_abc",
                ALLOWED_ORIGINS: "https://company.com",
                TOKEN_TTL_SECONDS: "1800",
            },
        })
    } finally {
        rmSync(root, { recursive: true, force: true })
    }
})

test("syncFromUpstream preserves wrangler.toml when user migrated away from wrangler.jsonc", () => {
    const root = mkdtempSync(join(tmpdir(), "gleap-clerk-toml-"))
    const upstreamDir = join(root, "upstream")
    const targetDir = join(root, "target")

    try {
        mkdirSync(join(upstreamDir, "src"), { recursive: true })
        mkdirSync(targetDir, { recursive: true })
        writeFileSync(join(upstreamDir, "src", "index.js"), "// worker\n")
        writeFileSync(join(upstreamDir, "wrangler.jsonc"), '{"name":"gleap-clerk","vars":{}}\n')
        writeFileSync(join(targetDir, "wrangler.toml"), 'name = "custom-toml"\n')

        const result = syncFromUpstream(upstreamDir, targetDir)
        assert.equal(result.wranglerStatus, "preserved-toml")
        assert.equal(existsSync(join(targetDir, "wrangler.jsonc")), false)
        assert.equal(
            readFileSync(join(targetDir, "wrangler.toml"), "utf8"),
            'name = "custom-toml"\n',
        )
    } finally {
        rmSync(root, { recursive: true, force: true })
    }
})
