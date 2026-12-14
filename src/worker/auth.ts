/**
 * Pure WebCrypto authentication built on `@takos-inc/edge-kit`:
 * - Takosumi Interface OAuth (`taksrv_*`) + RFC 9728 Protected Resource Metadata via `@takos-inc/edge-kit/auth`
 * - Takosumi Accounts OIDC PKCE (S256 + JWKS RS256/ES256 verification) & HMAC-signed HttpOnly cookies
 * - Decoupled browser `OIDC_OWNER_SUB` vs Interface OAuth `MCP_INTERFACE_OWNER_SUB`
 * - Optional standalone `APP_ACCESS_TOKEN` gate & fail-closed default
 * - Constant-time Bearer verification and same-origin CSRF protection
 */

import {
  authenticateRequest,
  createInterfaceTokenCache,
  createProtectedResourceMetadataResponse,
  extractBearerToken,
  timingSafeEqual,
  type AuthenticateRequestResult,
} from "@takos-inc/edge-kit/auth";
import {
  getCanonicalOrigin,
  jsonResponse,
  readBoundedBytes,
  readBoundedJson,
  withSecurityHeaders,
} from "@takos-inc/edge-kit/http";
import type { FetchLike } from "./types";

export interface AuthEnv {
  APP_URL?: string;
  APP_WORKSPACE_ID?: string;
  APP_CAPSULE_ID?: string;
  OIDC_ISSUER_URL?: string;
  OIDC_CLIENT_ID?: string;
  OIDC_CLIENT_SECRET?: string;
  OIDC_REDIRECT_URI?: string;
  OIDC_OWNER_SUB?: string;
  MCP_INTERFACE_OWNER_SUB?: string;
  APP_SESSION_SECRET?: string;
  APP_ACCESS_TOKEN?: string;
  MCP_AUTH_TOKEN?: string;
  ALLOW_UNAUTHENTICATED_ACCESS?: string;
  MCP_ALLOW_UNAUTHENTICATED?: string;
  __OIDC_FETCH__?: FetchLike;
}

export type AuthMode = "oidc" | "token" | "open" | "locked";

export interface AuthUser {
  sub: string;
  name?: string;
  email?: string;
  method: "oidc" | "token" | "open";
}

export interface AuthCheckResult {
  authenticated: boolean;
  authMode: AuthMode;
  user?: AuthUser;
  viaCookie?: boolean;
}

interface SessionCookiePayload extends Record<string, unknown> {
  kind: "session";
  sub: string;
  name?: string;
  email?: string;
  method: "oidc" | "token";
  exp: number;
}

interface OidcTxCookiePayload extends Record<string, unknown> {
  kind: "oidc_tx";
  state: string;
  nonce: string;
  code_verifier: string;
  redirect_uri: string;
  exp: number;
}

interface OidcDiscoveryDoc {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  token_endpoint_auth_methods_supported?: string[];
}

interface JwkKey {
  kty?: string;
  kid?: string;
  use?: string;
  alg?: string;
  crv?: string;
  n?: string;
  e?: string;
  x?: string;
  y?: string;
}

const SESSION_COOKIE_NAME = "takos_analytics_session";
const OIDC_TX_COOKIE_NAME = "takos_analytics_oidc_tx";
const SESSION_TTL_SECONDS = 86_400;
const OIDC_TX_TTL_SECONDS = 600;
const MAX_OIDC_DOC_BYTES = 64 * 1024;
const OIDC_TIMEOUT_MS = 5_000;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });
const interfaceTokenCache = createInterfaceTokenCache({ ttlMs: 30_000, maxEntries: 256 });

function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

function base64UrlDecode(input: string): Uint8Array {
  const padded = input.replace(/-/gu, "+").replace(/_/gu, "/") + "===".slice((input.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function randomToken(bytes = 32): string {
  return base64UrlEncode(crypto.getRandomValues(new Uint8Array(bytes)));
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(input));
  return base64UrlEncode(new Uint8Array(digest));
}

async function signCookiePayload(secret: string, payload: Record<string, unknown>): Promise<string> {
  const encoded = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, textEncoder.encode(encoded));
  return `${encoded}.${base64UrlEncode(new Uint8Array(sig))}`;
}

async function verifyCookiePayload<T extends Record<string, unknown>>(
  secret: string,
  cookieValue: string | undefined,
  expectedKind: string,
): Promise<T | null> {
  if (!cookieValue || !secret) return null;
  const dot = cookieValue.indexOf(".");
  if (dot <= 0 || dot !== cookieValue.lastIndexOf(".")) return null;
  const encoded = cookieValue.slice(0, dot);
  const sig = cookieValue.slice(dot + 1);
  if (!encoded || !sig) return null;

  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const expectedSigBytes = await crypto.subtle.sign("HMAC", key, textEncoder.encode(encoded));
  const expectedSig = base64UrlEncode(new Uint8Array(expectedSigBytes));
  if (!(await timingSafeEqual(sig, expectedSig))) return null;

  try {
    const parsed = JSON.parse(textDecoder.decode(base64UrlDecode(encoded))) as Record<
      string,
      unknown
    >;
    if (parsed.kind !== expectedKind) return null;
    if (typeof parsed.exp !== "number" || parsed.exp <= Math.floor(Date.now() / 1000)) return null;
    return parsed as T;
  } catch {
    return null;
  }
}

function parseCookies(request: Request): Record<string, string> {
  const header = request.headers.get("Cookie");
  if (!header) return {};
  const out: Record<string, string> = {};
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function buildSetCookie(options: {
  name: string;
  value: string;
  maxAge: number;
  path: string;
  secure: boolean;
}): string {
  const parts = [
    `${options.name}=${options.value}`,
    `Path=${options.path}`,
    `Max-Age=${options.maxAge}`,
    "HttpOnly",
    "SameSite=Lax",
  ];
  if (options.secure) parts.push("Secure");
  return parts.join("; ");
}

export function verifySameOriginCsrf(request: Request, configuredAppUrl?: string): boolean {
  const origin = request.headers.get("Origin");
  const expectedOrigin = getCanonicalOrigin(request, configuredAppUrl);
  const reqOrigin = new URL(request.url).origin;
  if (origin) {
    return origin === expectedOrigin || origin === reqOrigin;
  }
  const secFetchSite = request.headers.get("Sec-Fetch-Site");
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }
  return true;
}

export function getAuthMode(env: AuthEnv): AuthMode {
  const issuer = env.OIDC_ISSUER_URL?.trim() ?? "";
  const clientId = env.OIDC_CLIENT_ID?.trim() ?? "";
  if (issuer && clientId) return "oidc";
  if (env.APP_ACCESS_TOKEN?.trim()) return "token";
  if (env.ALLOW_UNAUTHENTICATED_ACCESS === "1") return "open";
  return "locked";
}

async function resolveSessionSecret(env: AuthEnv): Promise<string | null> {
  const configured = env.APP_SESSION_SECRET?.trim();
  if (configured && configured.length >= 16) return configured;
  const accessToken = env.APP_ACCESS_TOKEN?.trim();
  if (accessToken) {
    return sha256Hex(`takos-analytics-session-v1:${accessToken}`);
  }
  return null;
}

function isAllowedRemoteHttpsUrl(raw: string, allowTestHttp: boolean): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.username !== "" || parsed.password !== "") return false;
    if (parsed.protocol === "https:") return true;
    if (
      allowTestHttp &&
      parsed.protocol === "http:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

async function boundedOidcFetchBytes(
  fetchFn: FetchLike,
  url: string,
  init: RequestInit,
  maxBytes: number,
): Promise<{ status: number; bytes: Uint8Array } | { status: number; error: "too_large" | "http_error" }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), OIDC_TIMEOUT_MS);
  try {
    const res = await fetchFn(url, { ...init, redirect: "manual", signal: controller.signal });
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      return { status: res.status, error: "http_error" };
    }
    const bounded = await readBoundedBytes(res, maxBytes);
    if (!bounded.ok) {
      return { status: res.status, error: "too_large" };
    }
    return { status: res.status, bytes: bounded.bytes };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchOidcDiscovery(env: AuthEnv): Promise<OidcDiscoveryDoc> {
  const configuredIssuer = (env.OIDC_ISSUER_URL ?? "").trim().replace(/\/+$/u, "");
  const allowTestHttp = Boolean(env.__OIDC_FETCH__);
  if (!isAllowedRemoteHttpsUrl(configuredIssuer, allowTestHttp)) {
    throw new Error("OIDC_ISSUER_URL must be an https:// origin");
  }
  const fetchFn = env.__OIDC_FETCH__ ?? fetch;
  const fetched = await boundedOidcFetchBytes(
    fetchFn,
    `${configuredIssuer}/.well-known/openid-configuration`,
    { headers: { Accept: "application/json" } },
    MAX_OIDC_DOC_BYTES,
  );
  if ("error" in fetched) {
    if (fetched.error === "too_large") throw new Error("OIDC discovery document too large");
    throw new Error(`OIDC discovery failed with HTTP ${fetched.status}`);
  }
  const doc = JSON.parse(textDecoder.decode(fetched.bytes)) as Partial<OidcDiscoveryDoc>;

  if (typeof doc.issuer !== "string" || doc.issuer !== configuredIssuer) {
    throw new Error("OIDC discovery issuer mismatch");
  }
  if (
    typeof doc.authorization_endpoint !== "string" ||
    typeof doc.token_endpoint !== "string" ||
    typeof doc.jwks_uri !== "string"
  ) {
    throw new Error("OIDC discovery document missing required endpoints");
  }
  if (
    !isAllowedRemoteHttpsUrl(doc.authorization_endpoint, allowTestHttp) ||
    !isAllowedRemoteHttpsUrl(doc.token_endpoint, allowTestHttp) ||
    !isAllowedRemoteHttpsUrl(doc.jwks_uri, allowTestHttp)
  ) {
    throw new Error("OIDC endpoints must use https://");
  }
  return {
    issuer: doc.issuer,
    authorization_endpoint: doc.authorization_endpoint,
    token_endpoint: doc.token_endpoint,
    jwks_uri: doc.jwks_uri,
    token_endpoint_auth_methods_supported: Array.isArray(doc.token_endpoint_auth_methods_supported)
      ? doc.token_endpoint_auth_methods_supported.filter((x): x is string => typeof x === "string")
      : undefined,
  };
}

function parseJwtParts(token: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signingInput: string;
  signature: Uint8Array;
} | null {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return null;
  try {
    const header = JSON.parse(textDecoder.decode(base64UrlDecode(parts[0]))) as Record<
      string,
      unknown
    >;
    const payload = JSON.parse(textDecoder.decode(base64UrlDecode(parts[1]))) as Record<
      string,
      unknown
    >;
    const signature = base64UrlDecode(parts[2]);
    return { header, payload, signingInput: `${parts[0]}.${parts[1]}`, signature };
  } catch {
    return null;
  }
}

async function verifyJwtWithJwks(options: {
  token: string;
  jwksUri: string;
  expectedIssuer: string;
  expectedAudiences: readonly string[];
  expectedNonce?: string;
  ownerSub?: string;
  fetchFn: FetchLike;
}): Promise<Record<string, unknown> | null> {
  const parsed = parseJwtParts(options.token);
  if (!parsed) return null;

  const alg = parsed.header.alg;
  if (alg !== "RS256" && alg !== "ES256") return null;

  const fetchedJwks = await boundedOidcFetchBytes(
    options.fetchFn,
    options.jwksUri,
    { headers: { Accept: "application/json" } },
    256 * 1024,
  );
  if ("error" in fetchedJwks) return null;
  const jwksDoc = JSON.parse(textDecoder.decode(fetchedJwks.bytes)) as { keys?: JwkKey[] };
  if (!Array.isArray(jwksDoc.keys) || jwksDoc.keys.length === 0) return null;

  const kid = typeof parsed.header.kid === "string" ? parsed.header.kid : undefined;
  const candidates = jwksDoc.keys.filter((k) => {
    if (k.use && k.use !== "sig") return false;
    if (kid && k.kid && k.kid !== kid) return false;
    if (alg === "RS256") return k.kty === "RSA";
    return k.kty === "EC" && k.crv === "P-256";
  });

  let signatureValid = false;
  for (const jwk of candidates) {
    try {
      const importAlg: RsaHashedImportParams | EcKeyImportParams =
        alg === "RS256"
          ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }
          : { name: "ECDSA", namedCurve: "P-256" };
      const key = await crypto.subtle.importKey(
        "jwk",
        jwk as JsonWebKey,
        importAlg,
        false,
        ["verify"],
      );
      const verifyAlg: AlgorithmIdentifier | EcdsaParams =
        alg === "RS256" ? "RSASSA-PKCS1-v1_5" : { name: "ECDSA", hash: "SHA-256" };
      const ok = await crypto.subtle.verify(
        verifyAlg,
        key,
        parsed.signature as BufferSource,
        textEncoder.encode(parsed.signingInput),
      );
      if (ok) {
        signatureValid = true;
        break;
      }
    } catch {
      // Try next JWK
    }
  }
  if (!signatureValid) return null;

  const claims = parsed.payload;
  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.iss !== "string" || claims.iss !== options.expectedIssuer) return null;
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || nowSec >= claims.exp + 60) {
    return null;
  }
  if (typeof claims.nbf === "number" && Number.isFinite(claims.nbf) && nowSec + 60 < claims.nbf) {
    return null;
  }
  const aud = claims.aud;
  const audList = typeof aud === "string" ? [aud] : Array.isArray(aud) ? aud : [];
  if (
    options.expectedAudiences.length > 0 &&
    !audList.some((a) => typeof a === "string" && options.expectedAudiences.includes(a))
  ) {
    return null;
  }
  if (options.expectedNonce !== undefined) {
    if (
      typeof claims.nonce !== "string" ||
      !(await timingSafeEqual(claims.nonce, options.expectedNonce))
    ) {
      return null;
    }
  }
  if (typeof claims.sub !== "string" || claims.sub.trim() === "") return null;
  if (options.ownerSub && claims.sub !== options.ownerSub) return null;

  return claims;
}

export async function checkAppAuth(request: Request, env: AuthEnv): Promise<AuthCheckResult> {
  const mode = getAuthMode(env);

  if (mode === "open") {
    return {
      authenticated: true,
      authMode: "open",
      user: { sub: "local-owner", name: "Workspace Owner", method: "open" },
      viaCookie: false,
    };
  }
  if (mode === "locked") {
    return { authenticated: false, authMode: "locked" };
  }

  const accessToken = env.APP_ACCESS_TOKEN?.trim();
  const bearer = extractBearerToken(request);
  if (bearer && accessToken && (await timingSafeEqual(bearer, accessToken))) {
    return {
      authenticated: true,
      authMode: mode,
      user: { sub: "token-owner", name: "Access Token", method: "token" },
      viaCookie: false,
    };
  }

  const secret = await resolveSessionSecret(env);
  if (secret) {
    const cookies = parseCookies(request);
    const session = await verifyCookiePayload<SessionCookiePayload>(
      secret,
      cookies[SESSION_COOKIE_NAME],
      "session",
    );
    if (session) {
      if (mode === "oidc" && session.method !== "oidc") {
        return { authenticated: false, authMode: mode };
      }
      const ownerSub = env.OIDC_OWNER_SUB?.trim();
      if (mode === "oidc" && ownerSub && session.sub !== ownerSub) {
        return { authenticated: false, authMode: mode };
      }
      return {
        authenticated: true,
        authMode: mode,
        user: {
          sub: session.sub,
          name: session.name,
          email: session.email,
          method: session.method,
        },
        viaCookie: true,
      };
    }
  }

  return { authenticated: false, authMode: mode };
}

/**
 * Authorizes `/mcp` requests via `@takos-inc/edge-kit/auth`'s fail-closed `authenticateRequest`:
 * 1. Static write-only `MCP_AUTH_TOKEN`
 * 2. Takosumi Interface OAuth opaque `taksrv_*` token via `${OIDC_ISSUER_URL}/oauth/userinfo`
 *    (decoupled `MCP_INTERFACE_OWNER_SUB`, never conflating pairwise browser `OIDC_OWNER_SUB`)
 * 3. Explicit `MCP_ALLOW_UNAUTHENTICATED === "1"` only when no auth is configured
 */
export async function authorizeMcpRequest(
  request: Request,
  env: AuthEnv,
): Promise<AuthenticateRequestResult> {
  const origin = getCanonicalOrigin(request, env.APP_URL);
  const issuer = env.OIDC_ISSUER_URL?.trim().replace(/\/+$/u, "");
  const workspaceId = env.APP_WORKSPACE_ID?.trim();
  const capsuleId = env.APP_CAPSULE_ID?.trim();

  const interfaceOAuth =
    issuer && workspaceId && capsuleId
      ? {
          issuerUrl: issuer,
          expectedAudience: `${origin}/mcp`,
          workspaceId,
          capsuleId,
          requiredScope: "mcp.invoke",
          // Browser OIDC_OWNER_SUB is pairwise per OIDC client; Interface OAuth uses
          // Workspace Principal IDs validated by workspace_id + capsule_id + aud + scope.
          ownerSub: env.MCP_INTERFACE_OWNER_SUB?.trim() || undefined,
          cache: env.__OIDC_FETCH__ ? undefined : interfaceTokenCache,
          fetch: env.__OIDC_FETCH__ as typeof fetch | undefined,
          allowInsecureLocalhost: Boolean(env.__OIDC_FETCH__),
        }
      : undefined;

  return authenticateRequest(request, {
    staticToken: env.MCP_AUTH_TOKEN,
    interfaceOAuth,
    allowUnauthenticated: env.MCP_ALLOW_UNAUTHENTICATED === "1",
    realm: "mcp",
    resourceMetadataUrl: issuer ? `${origin}/.well-known/oauth-protected-resource` : undefined,
    scope: issuer ? "mcp.invoke" : undefined,
  });
}

/**
 * Serves RFC 9728 OAuth 2.0 Protected Resource Metadata via `@takos-inc/edge-kit/auth`.
 */
export function handleProtectedResourceMetadata(
  request: Request,
  url: URL,
  env: AuthEnv,
): Response | null {
  if (
    request.method !== "GET" ||
    (url.pathname !== "/.well-known/oauth-protected-resource" &&
      url.pathname !== "/.well-known/oauth-protected-resource/mcp")
  ) {
    return null;
  }
  const issuer = env.OIDC_ISSUER_URL?.trim().replace(/\/+$/u, "");
  if (!issuer) {
    return jsonResponse({ error: "OAuth authorization server is not configured" }, 404);
  }
  const origin = getCanonicalOrigin(request, env.APP_URL);
  const allowInsecureLocalhost = Boolean(env.__OIDC_FETCH__);
  try {
    return createProtectedResourceMetadataResponse({
      resource: `${origin}/mcp`,
      authorizationServers: [issuer],
      scopesSupported: ["mcp.invoke"],
      bearerMethodsSupported: ["header"],
      allowInsecureLocalhost,
    });
  } catch {
    return jsonResponse({ error: "Invalid OAuth protected resource configuration" }, 500);
  }
}

export async function handleAuthRoute(
  request: Request,
  url: URL,
  env: AuthEnv,
): Promise<Response | null> {
  const path = url.pathname;
  const isHttps = url.protocol === "https:" || (env.APP_URL?.startsWith("https://") ?? false);

  if (path === "/api/auth/status" && request.method === "GET") {
    const auth = await checkAppAuth(request, env);
    return jsonResponse({
      authenticated: auth.authenticated,
      authMode: auth.authMode,
      user: auth.user ?? null,
      loginUrl: auth.authMode === "oidc" ? "/api/auth/login" : null,
    });
  }

  if (path === "/api/auth/login" && request.method === "GET") {
    if (getAuthMode(env) !== "oidc") {
      return jsonResponse({ error: "OIDC is not configured on this instance" }, 400);
    }
    const secret = await resolveSessionSecret(env);
    if (!secret) {
      return jsonResponse({ error: "APP_SESSION_SECRET is required for OIDC login" }, 500);
    }
    try {
      const discovery = await fetchOidcDiscovery(env);
      const origin = getCanonicalOrigin(request, env.APP_URL);
      const redirectUri = env.OIDC_REDIRECT_URI?.trim() || `${origin}/api/auth/callback`;
      const state = randomToken(32);
      const nonce = randomToken(32);
      const codeVerifier = randomToken(32);
      const codeChallenge = await sha256Base64Url(codeVerifier);

      const txCookie = await signCookiePayload(secret, {
        kind: "oidc_tx",
        state,
        nonce,
        code_verifier: codeVerifier,
        redirect_uri: redirectUri,
        exp: Math.floor(Date.now() / 1000) + OIDC_TX_TTL_SECONDS,
      } satisfies OidcTxCookiePayload);

      const authUrl = new URL(discovery.authorization_endpoint);
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("client_id", env.OIDC_CLIENT_ID!.trim());
      authUrl.searchParams.set("redirect_uri", redirectUri);
      authUrl.searchParams.set("scope", "openid profile email");
      authUrl.searchParams.set("state", state);
      authUrl.searchParams.set("nonce", nonce);
      authUrl.searchParams.set("code_challenge", codeChallenge);
      authUrl.searchParams.set("code_challenge_method", "S256");

      return withSecurityHeaders(
        new Response(null, {
          status: 302,
          headers: {
            Location: authUrl.href,
            "Cache-Control": "no-store",
            "Set-Cookie": buildSetCookie({
              name: OIDC_TX_COOKIE_NAME,
              value: txCookie,
              maxAge: OIDC_TX_TTL_SECONDS,
              path: "/api/auth",
              secure: isHttps,
            }),
          },
        }),
      );
    } catch (err) {
      return jsonResponse(
        { error: err instanceof Error ? err.message : "OIDC login failed" },
        502,
      );
    }
  }

  if (path === "/api/auth/callback" && request.method === "GET") {
    if (getAuthMode(env) !== "oidc") {
      return jsonResponse({ error: "OIDC is not configured" }, 400);
    }
    const secret = await resolveSessionSecret(env);
    if (!secret) {
      return jsonResponse({ error: "APP_SESSION_SECRET is missing" }, 500);
    }
    const code = url.searchParams.get("code") ?? "";
    const state = url.searchParams.get("state") ?? "";
    const cookies = parseCookies(request);
    const tx = await verifyCookiePayload<OidcTxCookiePayload>(
      secret,
      cookies[OIDC_TX_COOKIE_NAME],
      "oidc_tx",
    );
    if (!tx || !code || !state || !(await timingSafeEqual(state, tx.state))) {
      return jsonResponse({ error: "Invalid or expired OIDC login state" }, 400);
    }

    try {
      const discovery = await fetchOidcDiscovery(env);
      const clientId = env.OIDC_CLIENT_ID!.trim();
      const clientSecret = env.OIDC_CLIENT_SECRET?.trim() ?? "";
      const form = new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: tx.redirect_uri,
        code_verifier: tx.code_verifier,
      });

      const tokenHeaders: Record<string, string> = {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      };
      const supportedMethods = discovery.token_endpoint_auth_methods_supported;
      const preferBasic =
        Boolean(clientSecret) &&
        (!supportedMethods ||
          supportedMethods.includes("client_secret_basic") ||
          !supportedMethods.includes("client_secret_post"));

      if (clientSecret && preferBasic) {
        tokenHeaders.Authorization = `Basic ${btoa(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`)}`;
      } else {
        form.set("client_id", clientId);
        if (clientSecret) form.set("client_secret", clientSecret);
      }

      const fetchFn = env.__OIDC_FETCH__ ?? fetch;
      const fetchedToken = await boundedOidcFetchBytes(
        fetchFn,
        discovery.token_endpoint,
        {
          method: "POST",
          headers: tokenHeaders,
          body: form.toString(),
        },
        MAX_OIDC_DOC_BYTES,
      );
      if ("error" in fetchedToken) {
        if (fetchedToken.error === "too_large") {
          return jsonResponse({ error: "OIDC token response too large" }, 502);
        }
        return jsonResponse({ error: "OIDC token exchange failed" }, 401);
      }
      const tokenJson = JSON.parse(textDecoder.decode(fetchedToken.bytes)) as {
        id_token?: string;
      };
      if (typeof tokenJson.id_token !== "string" || !tokenJson.id_token) {
        return jsonResponse({ error: "OIDC response missing id_token" }, 401);
      }
      const claims = await verifyJwtWithJwks({
        token: tokenJson.id_token,
        jwksUri: discovery.jwks_uri,
        expectedIssuer: discovery.issuer,
        expectedAudiences: [clientId],
        expectedNonce: tx.nonce,
        ownerSub: env.OIDC_OWNER_SUB?.trim() || undefined,
        fetchFn,
      });
      if (!claims) {
        return jsonResponse(
          { error: "OIDC ID token verification failed or account not authorized" },
          403,
        );
      }

      const sessionCookie = await signCookiePayload(secret, {
        kind: "session",
        sub: String(claims.sub),
        name: typeof claims.name === "string" ? claims.name : undefined,
        email: typeof claims.email === "string" ? claims.email : undefined,
        method: "oidc",
        exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS,
      } satisfies SessionCookiePayload);

      const headers = new Headers({ Location: "/", "Cache-Control": "no-store" });
      headers.append(
        "Set-Cookie",
        buildSetCookie({
          name: SESSION_COOKIE_NAME,
          value: sessionCookie,
          maxAge: SESSION_TTL_SECONDS,
          path: "/",
          secure: isHttps,
        }),
      );
      headers.append(
        "Set-Cookie",
        buildSetCookie({
          name: OIDC_TX_COOKIE_NAME,
          value: "",
          maxAge: 0,
          path: "/api/auth",
          secure: isHttps,
        }),
      );
      return withSecurityHeaders(new Response(null, { status: 302, headers }));
    } catch (err) {
      return jsonResponse(
        { error: err instanceof Error ? err.message : "OIDC callback failed" },
        502,
      );
    }
  }

  if (path === "/api/auth/token-login" && request.method === "POST") {
    if (!verifySameOriginCsrf(request, env.APP_URL)) {
      return jsonResponse({ error: "Cross-origin request rejected" }, 403);
    }
    const configuredToken = env.APP_ACCESS_TOKEN?.trim();
    if (!configuredToken) {
      return jsonResponse({ error: "Access token sign-in is not configured" }, 400);
    }
    const body = await readBoundedJson<{ token?: unknown }>(request, 16 * 1024);
    if (!body.ok) return jsonResponse({ error: body.error }, body.status);
    const data =
      body.data !== null && typeof body.data === "object" && !Array.isArray(body.data)
        ? body.data
        : {};
    const provided = typeof data.token === "string" ? data.token.trim() : "";
    if (!provided || !(await timingSafeEqual(provided, configuredToken))) {
      return jsonResponse({ error: "Invalid access token" }, 401);
    }
    const secret = await resolveSessionSecret(env);
    if (!secret) {
      return jsonResponse({ error: "Session secret unavailable" }, 500);
    }
    const sessionCookie = await signCookiePayload(secret, {
      kind: "session",
      sub: "token-owner",
      name: "Workspace Owner",
      method: "token",
      exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS,
    } satisfies SessionCookiePayload);

    return jsonResponse(
      { ok: true },
      200,
      {
        "Set-Cookie": buildSetCookie({
          name: SESSION_COOKIE_NAME,
          value: sessionCookie,
          maxAge: SESSION_TTL_SECONDS,
          path: "/",
          secure: isHttps,
        }),
      },
    );
  }

  if (path === "/api/auth/logout" && request.method === "POST") {
    if (!verifySameOriginCsrf(request, env.APP_URL)) {
      return jsonResponse({ error: "Cross-origin request rejected" }, 403);
    }
    return jsonResponse(
      { ok: true },
      200,
      {
        "Set-Cookie": buildSetCookie({
          name: SESSION_COOKIE_NAME,
          value: "",
          maxAge: 0,
          path: "/",
          secure: isHttps,
        }),
      },
    );
  }

  return null;
}
