import {
    cpSync,
    existsSync,
    mkdirSync,
    readdirSync,
    readFileSync,
    rmSync,
    writeFileSync,
} from "node:fs"
import { dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

const SYNC_DIRS = ["src", "test", "scripts"]
const SYNC_FILES = ["package.json", ".dev.vars.example", ".gitignore", "LICENSE", "README.md"]

export function stripJsoncCommentsAndTrailingCommas(text) {
    let out = ""
    let inString = false
    let escaped = false
    let inLineComment = false
    let inBlockComment = false

    for (let i = 0; i < text.length; i++) {
        const ch = text[i]
        const next = text[i + 1]

        if (inLineComment) {
            if (ch === "\n" || ch === "\r") {
                inLineComment = false
                out += ch
            }
            continue
        }

        if (inBlockComment) {
            if (ch === "*" && next === "/") {
                inBlockComment = false
                i++
            }
            continue
        }

        if (inString) {
            out += ch
            if (escaped) {
                escaped = false
            } else if (ch === "\\") {
                escaped = true
            } else if (ch === '"') {
                inString = false
            }
            continue
        }

        if (ch === '"') {
            inString = true
            out += ch
            continue
        }

        if (ch === "/" && next === "/") {
            inLineComment = true
            i++
            continue
        }

        if (ch === "/" && next === "*") {
            inBlockComment = true
            i++
            continue
        }

        out += ch
    }

    // Remove trailing commas outside strings
    let cleaned = ""
    inString = false
    escaped = false
    for (let i = 0; i < out.length; i++) {
        const ch = out[i]
        if (inString) {
            cleaned += ch
            if (escaped) {
                escaped = false
            } else if (ch === "\\") {
                escaped = true
            } else if (ch === '"') {
                inString = false
            }
            continue
        }
        if (ch === '"') {
            inString = true
            cleaned += ch
            continue
        }
        if (ch === ",") {
            let j = i + 1
            while (j < out.length && /\s/.test(out[j])) j++
            if (out[j] === "}" || out[j] === "]") {
                continue
            }
        }
        cleaned += ch
    }

    return cleaned
}

export function parseJsonc(text) {
    return JSON.parse(stripJsoncCommentsAndTrailingCommas(text))
}

function isPlainObject(value) {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value)
}

function deepEqual(a, b) {
    if (a === b) return true
    if (Array.isArray(a) && Array.isArray(b)) {
        return a.length === b.length && a.every((item, idx) => deepEqual(item, b[idx]))
    }
    if (isPlainObject(a) && isPlainObject(b)) {
        const keysA = Object.keys(a)
        const keysB = Object.keys(b)
        if (keysA.length !== keysB.length) return false
        return keysA.every(
            (key) => Object.prototype.hasOwnProperty.call(b, key) && deepEqual(a[key], b[key]),
        )
    }
    return false
}

export function mergeWranglerConfig(upstreamConfig, localConfig) {
    if (!isPlainObject(localConfig)) return { ...upstreamConfig }

    const merged = {
        ...upstreamConfig,
        ...localConfig,
    }

    if (typeof upstreamConfig.main === "string" && upstreamConfig.main.trim()) {
        merged.main = upstreamConfig.main
    }

    if (
        typeof upstreamConfig.compatibility_date === "string" &&
        (!localConfig.compatibility_date ||
            String(upstreamConfig.compatibility_date) > String(localConfig.compatibility_date))
    ) {
        merged.compatibility_date = upstreamConfig.compatibility_date
    }

    const upstreamVars = isPlainObject(upstreamConfig.vars) ? upstreamConfig.vars : {}
    const localVars = isPlainObject(localConfig.vars) ? localConfig.vars : {}
    if (Object.keys(upstreamVars).length > 0 || Object.keys(localVars).length > 0) {
        merged.vars = {
            ...upstreamVars,
            ...localVars,
        }
    }

    return merged
}

function syncDirectory(sourceDir, targetDir) {
    if (!existsSync(sourceDir)) return
    mkdirSync(targetDir, { recursive: true })

    const sourceEntries = new Set(readdirSync(sourceDir))
    for (const existing of readdirSync(targetDir)) {
        if (!sourceEntries.has(existing)) {
            rmSync(join(targetDir, existing), { recursive: true, force: true })
        }
    }

    for (const entry of sourceEntries) {
        cpSync(join(sourceDir, entry), join(targetDir, entry), { recursive: true, force: true })
    }
}

export function syncFromUpstream(upstreamDir, targetDir) {
    const srcRoot = resolve(upstreamDir)
    const dstRoot = resolve(targetDir)

    for (const dir of SYNC_DIRS) {
        syncDirectory(join(srcRoot, dir), join(dstRoot, dir))
    }

    for (const file of SYNC_FILES) {
        const srcFile = join(srcRoot, file)
        if (existsSync(srcFile)) {
            cpSync(srcFile, join(dstRoot, file), { force: true })
        }
    }

    const upstreamWranglerPath = join(srcRoot, "wrangler.jsonc")
    const targetWranglerJsoncPath = join(dstRoot, "wrangler.jsonc")
    const targetWranglerJsonPath = join(dstRoot, "wrangler.json")
    const targetWranglerTomlPath = join(dstRoot, "wrangler.toml")

    if (!existsSync(upstreamWranglerPath)) {
        return { wranglerStatus: "skipped" }
    }

    if (existsSync(targetWranglerTomlPath) && !existsSync(targetWranglerJsoncPath)) {
        return { wranglerStatus: "preserved-toml" }
    }

    const targetWranglerPath = existsSync(targetWranglerJsoncPath)
        ? targetWranglerJsoncPath
        : existsSync(targetWranglerJsonPath)
          ? targetWranglerJsonPath
          : targetWranglerJsoncPath

    if (!existsSync(targetWranglerPath)) {
        cpSync(upstreamWranglerPath, targetWranglerPath, { force: true })
        return { wranglerStatus: "created" }
    }

    const upstreamConfig = parseJsonc(readFileSync(upstreamWranglerPath, "utf8"))
    const localConfig = parseJsonc(readFileSync(targetWranglerPath, "utf8"))
    const mergedConfig = mergeWranglerConfig(upstreamConfig, localConfig)

    if (deepEqual(localConfig, mergedConfig)) {
        return { wranglerStatus: "unchanged" }
    }

    mkdirSync(dirname(targetWranglerPath), { recursive: true })
    writeFileSync(targetWranglerPath, `${JSON.stringify(mergedConfig, null, 4)}\n`, "utf8")
    return { wranglerStatus: "merged" }
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)
if (isMain) {
    const [upstreamDir, targetDir = process.cwd()] = process.argv.slice(2)
    if (!upstreamDir) {
        console.error("Usage: node scripts/sync-upstream.mjs <upstream-dir> [target-dir]")
        process.exit(1)
    }
    const result = syncFromUpstream(upstreamDir, targetDir)
    console.log(
        `Synced upstream files into ${resolve(targetDir)} (wrangler: ${result.wranglerStatus})`,
    )
}
