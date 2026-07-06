/**
 * Minimal Node HTTP server hosting Better Auth.
 *
 * All Better Auth routes (social sign-in, OAuth2/OIDC, DCR `/oauth2/register`,
 * JWKS, discovery) are served by its node handler. We add a tiny login page
 * (the OIDC `loginPage` target) with Google/Apple buttons, and a health check.
 */
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { toNodeHandler } from "better-auth/node";
import { auth } from "./auth.js";

const PORT = Number(process.env.PORT ?? 8080);
const handler = toNodeHandler(auth);

// Better Auth's oauth-provider redirects here (its loginPage) with the original
// signed authorize params in the query. Rather than serve an interactive HTML
// page (Claude's OAuth window doesn't run our JS), initiate Google sign-in
// server-side and 302 straight to Google. After Google, Better Auth returns to
// the authorize endpoint (via callbackURL) and resumes — a pure redirect chain
// that any OAuth-following client handles. Google is the only provider for now.
async function startLogin(req: IncomingMessage, res: ServerResponse, rawSearch: string) {
  const callbackURL = rawSearch ? "/api/auth/oauth2/authorize" + rawSearch : "/portal";
  try {
    const { headers, response } = await auth.api.signInSocial({
      body: { provider: "google", callbackURL },
      returnHeaders: true,
    });
    const setCookie = headers.getSetCookie();
    if (setCookie.length) res.setHeader("set-cookie", setCookie);
    const target = (response as { url?: string } | null)?.url;
    if (!target) {
      res.writeHead(500, { "content-type": "text/plain" });
      res.end("Could not start sign-in.");
      return;
    }
    res.writeHead(302, { location: target });
    res.end();
  } catch (err) {
    // eslint-disable-next-line no-console
    console.error("[login] signInSocial failed", err);
    res.writeHead(500, { "content-type": "text/plain" });
    res.end("Sign-in error.");
  }
}

// Better Auth redirects here when the client sends prompt=consent (which forces
// the consent screen even with skipConsent). For a personal MCP connector the
// login *is* the authorization, so auto-approve: call the consent endpoint with
// the signed oauth_query + the user's session, then 302 to the client callback.
async function handleConsent(req: IncomingMessage, res: ServerResponse, rawSearch: string) {
  const headers = new Headers();
  if (req.headers.cookie) headers.set("cookie", req.headers.cookie);
  const oauthQuery = rawSearch.startsWith("?") ? rawSearch.slice(1) : rawSearch;
  try {
    const result = await auth.api.oauth2Consent({
      body: { accept: true, oauth_query: oauthQuery },
      headers,
      returnHeaders: true,
    });
    const setCookie = result.headers.getSetCookie();
    if (setCookie.length) res.setHeader("set-cookie", setCookie);
    const target = (result.response as { url?: string } | null)?.url;
    if (!target) {
      res.writeHead(500, { "content-type": "text/plain" });
      res.end("Consent failed.");
      return;
    }
    res.writeHead(302, { location: target });
    res.end();
  } catch (err) {
    // eslint-disable-next-line no-console
    console.error("[consent] oauth2Consent failed", err);
    res.writeHead(500, { "content-type": "text/plain" });
    res.end("Consent error.");
  }
}

const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  // Raw query bytes (the URL API re-encodes .search, which breaks Better Auth's
  // signed oauth_query check on /consent). Take the query straight from req.url.
  const rawUrl = req.url ?? "/";
  const qIndex = rawUrl.indexOf("?");
  const rawSearch = qIndex >= 0 ? rawUrl.slice(qIndex) : "";
  if (url.pathname !== "/healthz") {
    // Request-level trace (path only, no query — avoids logging codes/tokens).
    // eslint-disable-next-line no-console
    console.log(`[req] ${req.method} ${url.pathname}`);
    res.on("finish", () => console.log(`[res] ${req.method} ${url.pathname} -> ${res.statusCode}`));
  }
  if (url.pathname === "/healthz") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"status":"ok"}');
    return;
  }
  if (url.pathname === "/login" && req.method === "GET") {
    void startLogin(req, res, rawSearch);
    return;
  }
  if (url.pathname === "/consent" && req.method === "GET") {
    void handleConsent(req, res, rawSearch);
    return;
  }
  // Claude sends prompt=consent on the initial authorize, which forces the
  // consent screen even with skipConsent. For a personal connector the login is
  // the authorization, so strip it from the initial (unsigned) request — the
  // signed resume after login has a `sig` and is left untouched.
  if (
    url.pathname === "/api/auth/oauth2/authorize" &&
    !url.searchParams.has("sig") &&
    url.searchParams.get("prompt") === "consent"
  ) {
    url.searchParams.delete("prompt");
    req.url = url.pathname + (url.searchParams.toString() ? `?${url.searchParams}` : "");
  }
  // Everything else -> Better Auth (async handler).
  void handler(req, res);
});

server.listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(`intervalsicu-mcp-auth listening on :${PORT}`);
});
