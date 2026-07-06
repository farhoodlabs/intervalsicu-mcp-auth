/**
 * Better Auth configuration — the Intervals.icu MCP product's identity provider.
 *
 * - Users sign in with Google / Apple (social providers).
 * - `oidcProvider` makes this an OAuth/OIDC authorization server with **Dynamic
 *   Client Registration** (RFC 7591), so Claude's MCP connector self-registers.
 * - `jwt` issues asymmetric-signed access tokens with a JWKS endpoint, which the
 *   MCP server verifies exactly like it verified Authentik.
 *
 * Identity note: the token `sub` is this service's user id. The MCP server and
 * portal both key per-user Intervals credentials on that same id, so identity is
 * consistent across the product (no Authentik involved).
 */
import { betterAuth } from "better-auth";
import { jwt } from "better-auth/plugins";
import { oauthProvider } from "@better-auth/oauth-provider";
import { Pool } from "pg";

function required(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`${name} is required`);
  return v;
}

const socialProviders: Record<string, unknown> = {};
if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
  socialProviders.google = {
    clientId: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
  };
}
if (process.env.APPLE_CLIENT_ID && process.env.APPLE_CLIENT_SECRET) {
  socialProviders.apple = {
    clientId: process.env.APPLE_CLIENT_ID,
    clientSecret: process.env.APPLE_CLIENT_SECRET,
    appBundleIdentifier: process.env.APPLE_APP_BUNDLE_IDENTIFIER,
  };
}

// Shares the MCP product's CNPG database. Better Auth's tables (user, session,
// account, jwks, oauthApplication, ...) don't collide with the app's `users`
// table, so they coexist in the default schema — same DB, no second instance.
export const pool = new Pool({
  connectionString: required("AUTH_DATABASE_URL"),
});

export const auth = betterAuth({
  // Public origin incl. the gateway path prefix (e.g. https://host/auth). The
  // gateway strips /auth before forwarding, so Better Auth's own routing uses
  // its default basePath while generated URLs/issuer keep the /auth prefix.
  baseURL: required("BETTER_AUTH_URL"),
  secret: required("BETTER_AUTH_SECRET"),
  logger: { level: (process.env.LOG_LEVEL as "debug" | "info") ?? "info" },
  trustedOrigins: (process.env.TRUSTED_ORIGINS ?? "").split(",").filter(Boolean),
  database: pool,
  socialProviders,
  plugins: [
    // oauth-provider looks up the jwt plugin (for JWKS-verifiable access tokens)
    // and errors if it isn't registered, so add it explicitly, before it.
    jwt(),
    // Current OAuth 2.1 provider (replaces the deprecated oidc-provider).
    // Bundles the JWT plugin, so access tokens are JWTs verifiable at /jwks —
    // exactly what the MCP server needs. DCR lets Claude self-register; the
    // unauthenticated variant is required because MCP clients register before
    // they have any credentials.
    oauthProvider({
      loginPage: "/login",
      // Required by the type; not shown because skipConsent auto-approves — for
      // a personal MCP connector, signing in *is* the authorization.
      consentPage: "/consent",
      skipConsent: true,
      allowDynamicClientRegistration: true,
      allowUnauthenticatedClientRegistration: true,
    }),
  ],
});
