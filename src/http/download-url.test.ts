import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { buildDownloadUrl, DOWNLOAD_URL_TTL_SEC, MAX_HOSTED_ATTACHMENT_BYTES, safeDownloadFilename, signDownloadToken, verifyDownloadToken } from './download-url.js';

const key = crypto.randomBytes(32);
const claims = { principalId: 'principal', sub: 'account', membershipVersion: 0, accessTokenHash: 'a'.repeat(64), messageId: 'message', attachmentId: 'attachment', filename: 'report.zip', mimeType: 'application/zip', size: 12 };

describe('attachment download capabilities', () => {
    it('round trips without placing the capability in the request path', () => {
        const { url, expiresInSec } = buildDownloadUrl('https://gmail.example', key, claims, Math.floor(Date.now() / 1000) + 120);
        const parsed = new URL(url);
        expect(parsed.origin).toBe('https://gmail.example');
        expect(expiresInSec).toBeGreaterThan(0);
        expect(parsed.pathname).toBe('/download');
        expect(verifyDownloadToken(key, parsed.hash.slice(1))).toMatchObject(claims);
    });

    it('expires no later than the access token or the maximum lifetime', () => {
        const token = signDownloadToken(key, claims, 130, 100_000);
        expect(verifyDownloadToken(key, token, 129_000)).toMatchObject(claims);
        expect(verifyDownloadToken(key, token, 130_000)).toBeNull();
        const long = signDownloadToken(key, claims, 100_000, 100_000);
        expect(verifyDownloadToken(key, long, (100 + DOWNLOAD_URL_TTL_SEC) * 1000)).toBeNull();
        expect(() => signDownloadToken(key, claims, 100, 100_000)).toThrow('expired');
    });

    it('rejects altered, malformed, oversized and differently signed claims', () => {
        const token = signDownloadToken(key, claims, 100_000, 100_000);
        const [body, mac] = token.split('.');
        const altered = Buffer.from(JSON.stringify({ ...claims, size: 1, iat: 100, exp: 120 })).toString('base64url');
        expect(verifyDownloadToken(key, `${altered}.${mac}`, 101_000)).toBeNull();
        expect(verifyDownloadToken(crypto.randomBytes(32), token, 101_000)).toBeNull();
        expect(verifyDownloadToken(key, `${body}.bad`, 101_000)).toBeNull();
        expect(verifyDownloadToken(key, 'a'.repeat(8193), 101_000)).toBeNull();
        const oversize = signDownloadToken(key, { ...claims, size: MAX_HOSTED_ATTACHMENT_BYTES + 1 }, 100_000, 100_000);
        expect(verifyDownloadToken(key, oversize, 101_000)).toBeNull();
    });

    it.each(['', 'nodot', '.sig', 'body.', 'a.b.c'])('rejects malformed token %j', (t) => {
        expect(verifyDownloadToken(key, t)).toBeNull();
    });

    it('sanitizes filenames without exposing filesystem paths or header controls', () => {
        expect(safeDownloadFilename('')).toBe('attachment');
        expect(safeDownloadFilename('../../etc/passwd')).toBe('passwd');
        expect(safeDownloadFilename('a"b\r\nc.txt')).toBe('a_b__c.txt');
        expect(safeDownloadFilename('a'.repeat(199) + '😀x')).toBe('a'.repeat(199) + '😀');
        expect(() => encodeURIComponent(safeDownloadFilename('broken\uD800'))).not.toThrow();
    });

    it('never returns a capability that the verifier rejects for oversized metadata', () => {
        const long = { ...claims, filename: 'x'.repeat(3000), mimeType: 'a'.repeat(3000) };
        const { url } = buildDownloadUrl('https://gmail.example', key, long, Math.floor(Date.now() / 1000) + 60);
        expect(verifyDownloadToken(key, new URL(url).hash.slice(1))).toMatchObject({ filename: 'x'.repeat(200), mimeType: 'a'.repeat(255) });
        expect(() => buildDownloadUrl('https://gmail.example', key, { ...claims, attachmentId: 'x'.repeat(5000) }, Math.floor(Date.now() / 1000) + 60)).toThrow('Invalid attachment capability');
    });
});
