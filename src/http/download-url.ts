// Short-lived signed download URLs for attachments (remote mode).
import crypto from 'crypto';

export const DOWNLOAD_URL_TTL_SEC = 15 * 60;
export const MAX_HOSTED_ATTACHMENT_BYTES = 30 * 1024 * 1024;
export const MAX_INLINE_ATTACHMENT_BYTES = 10 * 1024 * 1024;

export interface DownloadSpec {
    messageId: string;
    attachmentId: string;
    filename: string;
    mimeType: string;
    size: number;
}

export interface DownloadClaims extends DownloadSpec {
    principalId: string;
    /** Google subject of the linked account the attachment is fetched with. */
    sub: string;
    accessTokenHash: string;
    membershipVersion: number;
    iat: number;
    exp: number;
}

function signingKey(key: Buffer): Buffer {
    return crypto.createHmac('sha256', key).update('gmail-mcp-download-url-v1').digest();
}

function signature(key: Buffer, body: string): string {
    return crypto.createHmac('sha256', signingKey(key)).update(body).digest('base64url');
}

export function signDownloadToken(
    key: Buffer,
    claims: Omit<DownloadClaims, 'iat' | 'exp'>,
    accessExpiresAtSec: number,
    now = Date.now(),
): string {
    const iat = Math.floor(now / 1000);
    const exp = Math.min(iat + DOWNLOAD_URL_TTL_SEC, accessExpiresAtSec);
    if (!Number.isSafeInteger(accessExpiresAtSec) || exp <= iat) throw new Error('Access token expired');
    const body = Buffer.from(JSON.stringify({ ...claims, iat, exp })).toString('base64url');
    return `${body}.${signature(key, body)}`;
}

export function verifyDownloadToken(key: Buffer, token: string, now = Date.now()): DownloadClaims | null {
    if (token.length > 8192 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(token)) return null;
    const [body, supplied] = token.split('.');
    const actual = Buffer.from(supplied);
    const expected = Buffer.from(signature(key, body));
    if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
    let parsed: unknown;
    try { parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch { return null; }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const c = parsed as Record<string, unknown>;
    if (!['principalId', 'sub', 'messageId', 'attachmentId', 'filename', 'mimeType'].every(
        field => typeof c[field] === 'string' && (c[field] as string).length > 0 && (c[field] as string).length <= 2048,
    ) || typeof c.accessTokenHash !== 'string' || !/^[a-f0-9]{64}$/.test(c.accessTokenHash) ||
        !Number.isSafeInteger(c.size) || Number(c.size) < 0 || Number(c.size) > MAX_HOSTED_ATTACHMENT_BYTES ||
        !Number.isSafeInteger(c.membershipVersion) || Number(c.membershipVersion) < 0 ||
        !Number.isSafeInteger(c.iat) || !Number.isSafeInteger(c.exp)) return null;
    const second = Math.floor(now / 1000);
    if (Number(c.iat) > second || Number(c.exp) <= second || Number(c.exp) - Number(c.iat) > DOWNLOAD_URL_TTL_SEC) return null;
    return c as unknown as DownloadClaims;
}

export function buildDownloadUrl(baseUrl: string, key: Buffer, claims: Omit<DownloadClaims, 'iat' | 'exp'>, accessExpiresAtSec: number): { url: string; expiresInSec: number } {
    const now = Date.now();
    const normalized = { ...claims, filename: safeDownloadFilename(claims.filename), mimeType: claims.mimeType.slice(0, 255) || 'application/octet-stream' };
    const token = signDownloadToken(key, normalized, accessExpiresAtSec, now);
    if (!verifyDownloadToken(key, token, now)) throw new Error('Invalid attachment capability');
    return { url: `${baseUrl}/download#${token}`, expiresInSec: Math.min(DOWNLOAD_URL_TTL_SEC, accessExpiresAtSec - Math.floor(now / 1000)) };
}

export function safeDownloadFilename(name: string): string {
    const base = name.split(/[\\/]/).pop() || 'attachment';
    const valid = Buffer.from(base.replace(/[\u0000-\u001f\u007f"]/g, '_'), 'utf8').toString('utf8');
    return Array.from(valid).slice(0, 200).join('') || 'attachment';
}
