/**
 * Apply Better Auth's schema to the database, using the same core version the
 * app runs on (no CLI, no version drift). Run as a k8s initContainer, mirroring
 * the MCP server's Alembic step. Idempotent — a no-op once the schema is current.
 */
import { getMigrations } from "better-auth/db/migration";
import { auth } from "./auth.js";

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

process.exit(0);
