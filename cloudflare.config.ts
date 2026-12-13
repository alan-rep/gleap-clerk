import { bindings, defineConfig } from "cf/config"

export default defineConfig({
    worker: {
        name: "gleap-clerk",
        compatibilityDate: "2024-12-01",
        entrypoint: "src/index.js",
        env: {
            GLEAP_IDENTITY_KEY_ID: bindings.secret(),
            GLEAP_IDENTITY_SECRET: bindings.secret(),
            CLERK_PUBLISHABLE_KEY: bindings.text(""),
            CLERK_ISSUER: bindings.text(""),
            ALLOWED_ORIGINS: bindings.text("*"),
            TOKEN_TTL_SECONDS: bindings.text("1800"),
        },
    },
})
