import { describe, it, expect } from 'vitest';
import crypto from 'crypto';
import { signDownloadToken, verifyDownloadToken, buildDownloadUrl, safeDownloadFilename } from './download-url.js';

const key = crypto.randomBytes(32);
const claims = {
    principalId: 'p1',
    sub: 'google-sub-1',
    messageId: 'm1',
    attachmentId: 'a1',
    filename: 'report.pdf',
    mimeType: 'application/pdf',
};

describe('download tokens', () => {
    it('round-trips claims', () => {
        const token = signDownloadToken(key, claims);
        expect(verifyDownloadToken(key, token)).toMatchObject(claims);
    });

    it('rejects an expired token', () => {
        const token = signDownloadToken(key, claims, 0, 60);
        expect(verifyDownloadToken(key, token, 61_000)).toBeNull();
        expect(verifyDownloadToken(key, token, 59_000)).not.toBeNull();
    });

    it('rejects a tampered payload', () => {
        const token = signDownloadToken(key, claims);
        const [, sig] = token.split('.');
        const forged = Buffer.from(
            JSON.stringify({ ...claims, attachmentId: 'other', exp: Math.floor(Date.now() / 1000) + 600 }),
        ).toString('base64url');
        expect(verifyDownloadToken(key, `${forged}.${sig}`)).toBeNull();
    });

    it('rejects a token signed with a different key', () => {
        const token = signDownloadToken(crypto.randomBytes(32), claims);
        expect(verifyDownloadToken(key, token)).toBeNull();
    });

    it.each(['', 'nodot', '.sig', 'body.', 'a.b.c'])('rejects malformed token %j', (t) => {
        expect(verifyDownloadToken(key, t)).toBeNull();
    });

    it('builds a URL under the base URL that verifies', () => {
        const { url, expiresInSec } = buildDownloadUrl('https://gmail.example.com', key, claims);
        expect(url.startsWith('https://gmail.example.com/download/')).toBe(true);
        expect(expiresInSec).toBeGreaterThan(0);
        expect(verifyDownloadToken(key, url.split('/download/')[1])).toMatchObject(claims);
    });
});

describe('safeDownloadFilename', () => {
    it('drops path components and header-breaking characters', () => {
        expect(safeDownloadFilename('../../etc/passwd')).toBe('passwd');
        expect(safeDownloadFilename('a"b\r\nc.txt')).toBe('a_b__c.txt');
        expect(safeDownloadFilename('')).toBe('attachment');
    });
});
