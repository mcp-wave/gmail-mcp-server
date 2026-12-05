// Short-lived signed download URLs for attachments (remote mode).
//
// Returning a large attachment as a base64 blob in a tool result burns the
// model's context and hits transport limits, so the remote server instead hands
// back a URL the agent can fetch (curl, a download tool, a browser). The URL is a
// stateless capability: an HMAC-signed token naming one principal, one linked
// account, one message and one attachment, valid for a few minutes. Nothing is
// stored server-side, so it works across instances and restarts.

import crypto from 'crypto';

export const DOWNLOAD_URL_TTL_SEC = 15 * 60;

export interface DownloadSpec {
    messageId: string;
    attachmentId: string;
    filename: string;
    mimeType: string;
}

export interface DownloadClaims extends DownloadSpec {
    principalId: string;
    /** Google subject of the linked account the attachment is fetched with. */
    sub: string;
    /** Expiry, unix seconds. */
    exp: number;
}

// Separate key from the token-encryption key so the two uses cannot be confused.
function signingKey(encryptionKey: Buffer): Buffer {
    return crypto.createHmac('sha256', encryptionKey).update('gmail-mcp-download-url-v1').digest();
}

function sign(key: Buffer, body: string): string {
    return crypto.createHmac('sha256', key).update(body).digest('base64url');
}

/** Mint a signed token for one attachment. */
export function signDownloadToken(
    encryptionKey: Buffer,
    claims: Omit<DownloadClaims, 'exp'>,
    now: number = Date.now(),
    ttlSec: number = DOWNLOAD_URL_TTL_SEC,
): string {
    const payload: DownloadClaims = { ...claims, exp: Math.floor(now / 1000) + ttlSec };
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return `${body}.${sign(signingKey(encryptionKey), body)}`;
}

/** Verify signature and expiry. Returns the claims, or null for any invalid token. */
export function verifyDownloadToken(
    encryptionKey: Buffer,
    token: string,
    now: number = Date.now(),
): DownloadClaims | null {
    const dot = token.indexOf('.');
    if (dot <= 0 || dot === token.length - 1) return null;
    const body = token.slice(0, dot);
    const given = Buffer.from(token.slice(dot + 1));
    const expected = Buffer.from(sign(signingKey(encryptionKey), body));
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;

    let claims: unknown;
    try {
        claims = JSON.parse(Buffer.from(body, 'base64url').toString('utf-8'));
    } catch {
        return null;
    }
    if (!claims || typeof claims !== 'object') return null;
    const c = claims as Record<string, unknown>;
    for (const k of ['principalId', 'sub', 'messageId', 'attachmentId', 'filename', 'mimeType'] as const) {
        if (typeof c[k] !== 'string') return null;
    }
    if (typeof c.exp !== 'number' || c.exp * 1000 <= now) return null;
    return c as unknown as DownloadClaims;
}

/** Full URL for an attachment download. */
export function buildDownloadUrl(
    baseUrl: string,
    encryptionKey: Buffer,
    claims: Omit<DownloadClaims, 'exp'>,
): { url: string; expiresInSec: number } {
    const token = signDownloadToken(encryptionKey, claims);
    return { url: `${baseUrl}/download/${token}`, expiresInSec: DOWNLOAD_URL_TTL_SEC };
}

/** Strip anything that could break out of a Content-Disposition header value. */
export function safeDownloadFilename(name: string): string {
    const base = name.split(/[\\/]/).pop() || 'attachment';
    // eslint-disable-next-line no-control-regex
    return base.replace(/[\u0000-\u001f\u007f"]/g, '_').slice(0, 200) || 'attachment';
}
