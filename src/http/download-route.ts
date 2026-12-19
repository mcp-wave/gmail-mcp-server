import type { RequestHandler } from 'express';
import type { OAuthStore } from './store.js';
import { hasScope } from '../scopes.js';
import { MAX_HOSTED_ATTACHMENT_BYTES, safeDownloadFilename, verifyDownloadToken } from './download-url.js';

const MAX_JSON_BYTES = Math.ceil(MAX_HOSTED_ATTACHMENT_BYTES * 4 / 3) + 65_536;
const MAX_CONCURRENT_DOWNLOADS = 4;
let activeDownloads = 0;

// Both issuing a capability and redeeming it fetch the entire attachment.
export function tryAcquireDownload(): (() => void) | undefined {
    if (activeDownloads >= MAX_CONCURRENT_DOWNLOADS) return undefined;
    activeDownloads++;
    return () => { activeDownloads--; };
}

type ClientProvider = { getForUser(sub: string): Promise<{
    gmail: { users: { messages: { attachments: { get(
        params: { userId: string; messageId: string; id: string },
        options: { maxContentLength: number; maxRedirects: number; timeout: number; signal: AbortSignal },
    ): Promise<{ data: { data?: string | null } }> } } } };
    scopeNames: string[];
}> };

/** The fragment is never transmitted in a URL; clients present it as a bearer header. */
export function createDownloadHandler(key: Buffer, store: OAuthStore, cache: ClientProvider, resourceUrl: string, mcpScope: string): RequestHandler {
    const audience = new URL(resourceUrl).href;
    return async (req, res) => {
        res.set({ 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
        const unavailable = () => { res.status(404).type('text/plain').send('Attachment unavailable.'); };
        const match = /^Bearer ([A-Za-z0-9_.-]+)$/i.exec(req.get('authorization') || '');
        const claims = match ? verifyDownloadToken(key, match[1]) : null;
        if (!claims) { unavailable(); return; }
        const releaseSlot = tryAcquireDownload();
        if (!releaseSlot) { res.status(503).type('text/plain').send('Download capacity reached.'); return; }
        const controller = new AbortController();
        let settled = false;
        let closed = false;
        let released = false;
        const release = () => {
            if (!released && settled && closed) {
                released = true;
                clearTimeout(timer);
                releaseSlot();
            }
        };
        const onClose = () => {
            closed = true;
            controller.abort();
            release();
        };
        res.once('finish', onClose);
        res.once('close', onClose);
        const timer = setTimeout(() => {
            controller.abort();
            res.destroy();
        }, 60_000);
        const aborted = new Promise<never>((_, reject) => {
            controller.signal.addEventListener('abort', () => reject(new Error('Download cancelled')), { once: true });
        });
        const work = async () => {
            const token = await store.getAccessTokenByHash(claims.accessTokenHash);
            controller.signal.throwIfAborted();
            if (!token || token.principalId !== claims.principalId || token.expiresAtSec <= Math.floor(Date.now() / 1000) ||
                token.resource !== audience || token.mcpScope !== mcpScope) { unavailable(); return; }
            const principal = await store.getPrincipal(claims.principalId);
            controller.signal.throwIfAborted();
            if (!principal || !principal.accountSubs.includes(claims.sub) ||
                (principal.membershipVersion ?? 0) !== claims.membershipVersion) { unavailable(); return; }
            const { gmail, scopeNames } = await cache.getForUser(claims.sub);
            controller.signal.throwIfAborted();
            if (!hasScope(scopeNames, ['gmail.readonly', 'gmail.modify'])) { unavailable(); return; }
            const result = await gmail.users.messages.attachments.get(
                { userId: 'me', messageId: claims.messageId, id: claims.attachmentId },
                { maxContentLength: MAX_JSON_BYTES, maxRedirects: 0, timeout: 30_000, signal: controller.signal },
            );
            controller.signal.throwIfAborted();
            const data: unknown = result?.data?.data;
            if (typeof data !== 'string' || data.length > Math.ceil(claims.size * 4 / 3) + 4 ||
                !/^[A-Za-z0-9_-]*={0,2}$/.test(data)) { unavailable(); return; }
            const bytes = Buffer.from(data, 'base64url');
            if (bytes.length !== claims.size || bytes.length > MAX_HOSTED_ATTACHMENT_BYTES) { unavailable(); return; }
            const name = safeDownloadFilename(claims.filename);
            const encoded = encodeURIComponent(name).replace(/['()*]/g, char => `%${char.charCodeAt(0).toString(16).toUpperCase()}`);
            res.set({
                'Content-Type': 'application/octet-stream',
                'Content-Length': String(bytes.length),
                'Content-Disposition': `attachment; filename="${name.replace(/[^\x20-\x7e]/g, '_')}"; filename*=UTF-8''${encoded}`,
                'Content-Security-Policy': "sandbox; default-src 'none'",
            });
            res.send(bytes);
        };
        try {
            await Promise.race([work(), aborted]);
        } catch {
            if (!res.destroyed && !res.writableEnded) res.status(502).type('text/plain').send('Attachment could not be retrieved.');
        } finally {
            settled = true;
            release();
        }
    };
}
