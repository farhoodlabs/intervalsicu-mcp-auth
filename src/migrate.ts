/**
 * Apply Better Auth's schema to the database, using the same core version the
 * app runs on (no CLI, no version drift). Run as a k8s initContainer, mirroring
 * the MCP server's Alembic step. Idempotent — a no-op once the schema is current.
 */
import { getMigrations } from "better-auth/db/migration";
import { auth, pool } from "./auth.js";

const { toBeCreated, toBeAdded, runMigrations } = await getMigrations(auth.options);

if (toBeCreated.length === 0 && toBeAdded.length === 0) {
  console.log("better-auth schema already current; nothing to apply");
} else {
  console.log(
    `applying better-auth schema: ${toBeCreated.length} table(s) to create, ` +
      `${toBeAdded.length} table(s) to alter`,
  );
  await runMigrations();
  console.log("better-auth schema applied");
}

// Seed the portal as a stable public (PKCE) OIDC client. Better Auth hashes
// confidential secrets, so the portal uses PKCE with no secret. Idempotent.
const portalClientId = process.env.PORTAL_CLIENT_ID ?? "intervalsicu-portal";
const portalRedirect =
  process.env.PORTAL_REDIRECT_URI ?? "https://intervalsicu.farhoodlabs.com/portal/auth/callback";
await pool.query(
  `INSERT INTO "oauthClient"
     (id, "clientId", "clientSecret", public, "requirePKCE", "tokenEndpointAuthMethod",
      "redirectUris", "grantTypes", "responseTypes", scopes, type, "skipConsent", disabled,
      name, "createdAt", "updatedAt")
   VALUES ($1, $1, NULL, true, true, 'none',
      $2::jsonb, $3::jsonb, $4::jsonb, $5::jsonb, 'web', true, false,
      'Intervals.icu MCP portal', now(), now())
   ON CONFLICT ("clientId") DO UPDATE SET
     "redirectUris" = EXCLUDED."redirectUris", public = true, "requirePKCE" = true,
     "tokenEndpointAuthMethod" = 'none', "skipConsent" = true, disabled = false,
     "updatedAt" = now()`,
  [
    portalClientId,
    JSON.stringify([portalRedirect]),
    JSON.stringify(["authorization_code", "refresh_token"]),
    JSON.stringify(["code"]),
    JSON.stringify(["openid", "email", "profile"]),
  ],
);
console.log(`seeded portal OAuth client '${portalClientId}' (public + PKCE)`);

process.exit(0);
