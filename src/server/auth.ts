import { and, eq, gt, isNull } from 'drizzle-orm';
import type { NextFunction, Request, Response } from 'express';
import dns from 'node:dns/promises';
import net from 'node:net';
import { db } from '../db/index.js';
import { apiKeys, sessions, users } from '../db/schema.js';
import { sha256Hex } from './crypto.js';
import type { AuthUser } from '../shared/types.js';

export interface AuthenticatedRequest extends Request {
  user?: AuthUser;
  sessionToken?: string;
}

export interface ApiKeyRequest extends Request {
  apiKey?: {
    id: string;
    userId: string;
    name: string;
    scopes: string[];
  };
}

export async function resolveUserFromToken(token: string): Promise<AuthUser | null> {
  if (!token) return null;
  const tokenHash = sha256Hex(token);
  const now = new Date();
  const rows = await db
    .select({
      userId: users.id,
      email: users.email,
      name: users.name,
      role: users.role,
    })
    .from(sessions)
    .innerJoin(users, eq(sessions.userId, users.id))
    .where(and(eq(sessions.tokenHash, tokenHash), gt(sessions.expiresAt, now)))
    .limit(1);

  if (rows.length === 0) return null;
  return {
    id: rows[0].userId,
    email: rows[0].email,
    name: rows[0].name,
    role: rows[0].role,
  };
}

export async function requireUserAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';

  if (!token) {
    res.status(401).json({ error: 'Authentication required. Provide Authorization: Bearer <token>.' });
    return;
  }

  try {
    const user = await resolveUserFromToken(token);
    if (!user) {
      res.status(401).json({ error: 'Invalid or expired session token.' });
      return;
    }
    req.user = user;
    req.sessionToken = token;
    next();
  } catch (err) {
    next(err);
  }
}

export async function requireApiKeyAuth(
  req: ApiKeyRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const headerKey = typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'].trim() : '';
  const authHeader = req.headers.authorization;
  const apiKeyAuth = authHeader?.startsWith('ApiKey ') ? authHeader.slice(7).trim() : '';
  const rawKey = headerKey || apiKeyAuth;

  if (!rawKey) {
    res.status(401).json({
      error: 'Ingest API key required. Supply X-API-Key header or Authorization: ApiKey <key>.',
    });
    return;
  }

  try {
    const keyHash = sha256Hex(rawKey);
    const rows = await db
      .select()
      .from(apiKeys)
      .where(and(eq(apiKeys.keyHash, keyHash), isNull(apiKeys.revokedAt)))
      .limit(1);

    if (rows.length === 0) {
      res.status(403).json({ error: 'Invalid or revoked API key.' });
      return;
    }

    const record = rows[0];
    await db
      .update(apiKeys)
      .set({ lastUsedAt: new Date() })
      .where(eq(apiKeys.id, record.id));

    req.apiKey = {
      id: record.id,
      userId: record.userId,
      name: record.name,
      scopes: record.scopes,
    };
    next();
  } catch (err) {
    next(err);
  }
}

function isPrivateOrBlockedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast (224/4) + reserved (240/4)
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::1' || lower === '::') return true;
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // unique local
    if (lower.startsWith('fe80')) return true; // link-local
    if (lower.startsWith('ff')) return true; // multicast
    // IPv4-mapped ::ffff:a.b.c.d  (and hex form ::ffff:7f00:1)
    if (lower.startsWith('::ffff:')) {
      const tail = lower.slice('::ffff:'.length);
      if (net.isIPv4(tail)) return isPrivateOrBlockedIp(tail);
      // Hex form ::ffff:7f00:1 -> last two groups encode an IPv4 address.
      const groups = tail.split(':').filter(Boolean);
      if (groups.length >= 2) {
        const toNum = (g: string) => parseInt(g, 16);
        const [h, l] = [toNum(groups[groups.length - 2]), toNum(groups[groups.length - 1])];
        const v4 = `${(h >> 8) & 255}.${h & 255}.${(l >> 8) & 255}.${l & 255}`;
        return isPrivateOrBlockedIp(v4);
      }
      return true;
    }
    // IPv4/IPv6 translation prefix 64:ff9b::/96 (maps to an IPv4 target)
    if (lower.startsWith('64:ff9b:')) return true;
    // Teredo 2001:0000::/32 embeds an IPv4 address; block conservatively.
    if (lower.startsWith('2001:0:')) return true;
    return false;
  }
  return true;
}

export async function assertSafeOutboundUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported URL scheme "${parsed.protocol}". Only http/https allowed.`);
  }

  // Block credentials embedded in the URL (user:pass@host) to avoid confusion/leak.
  if (parsed.username || parsed.password) {
    throw new Error('Blocked outbound URL containing embedded credentials.');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal' ||
    hostname.endsWith('.local')
  ) {
    throw new Error(`Blocked outbound request to restricted host "${hostname}".`);
  }

  if (net.isIP(hostname)) {
    if (isPrivateOrBlockedIp(hostname)) {
      throw new Error(`Blocked outbound request to private/loopback IP "${hostname}".`);
    }
    return parsed;
  }

  // Resolve and validate EVERY resolved address. A DNS failure is treated as a
  // hard failure (not a pass) so an unresolved/blocked host cannot slip through.
  let resolved: { address: string }[];
  try {
    resolved = await dns.lookup(hostname, { all: true });
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('Blocked outbound')) {
      throw err;
    }
    throw new Error(`Blocked outbound request: could not resolve host "${hostname}".`);
  }

  for (const entry of resolved) {
    if (isPrivateOrBlockedIp(entry.address)) {
      throw new Error(`Blocked outbound request resolving to private IP (${entry.address}).`);
    }
  }

  return parsed;
}

// SSRF-hardened fetch (SECURITY_AUDIT.md #3):
//   * redirect: 'manual'  -> we validate each redirect hop instead of letting
//     fetch follow a public URL that 302s to 169.254.169.254.
//   * every hop (initial + each redirect Location) passes assertSafeOutboundUrl.
const MAX_REDIRECTS = 5;

// The global fetch `Response` (not Express's `Response`, which shadows the name
// in this module). Deriving it from `fetch` keeps the type correct.
type FetchResponse = Awaited<ReturnType<typeof fetch>>;

export async function safeFetch(
  rawUrl: string,
  init: RequestInit = {}
): Promise<FetchResponse> {
  let current = await assertSafeOutboundUrl(rawUrl);
  let method = (init.method || 'GET').toUpperCase();

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    // Re-validate immediately before each request to narrow the DNS-rebinding window.
    const resp: FetchResponse = await fetch(current.toString(), {
      ...init,
      redirect: 'manual',
      method,
    });

    if (resp.status >= 300 && resp.status < 400) {
      const loc = resp.headers.get('location');
      if (!loc) return resp;
      const next = new URL(loc, current);
      // Validate the redirect target against private/link-local/metadata blocks.
      current = await assertSafeOutboundUrl(next.toString());
      // 303 always becomes GET; 301/302 typically drop the body.
      if (
        resp.status === 303 ||
        ((resp.status === 301 || resp.status === 302) && method !== 'GET' && method !== 'HEAD')
      ) {
        method = 'GET';
      }
      continue;
    }
    return resp;
  }
  throw new Error(`Too many redirects (>${MAX_REDIRECTS}) for outbound request.`);
}
