import { afterEach, describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import express from 'express';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { createDownloadHandler } from './download-route.js';
import { buildDownloadUrl, MAX_HOSTED_ATTACHMENT_BYTES, signDownloadToken } from './download-url.js';
import type { AccessTokenRecord, OAuthStore } from './store.js';

const key = crypto.randomBytes(32);
const now = () => Math.floor(Date.now() / 1000);
const bytes = Buffer.from('PK\u0003\u0004fixture');
const claims = { principalId: 'p1', sub: 's1', accessTokenHash: 'a'.repeat(64), messageId: 'm1', attachmentId: 'a1', filename: '../report.zip', mimeType: 'application/zip', size: bytes.length };
const tokenRecord = () => ({ clientId: 'client', principalId: 'p1', mcpScope: 'gmail', resource: 'https://gmail.example/mcp', familyId: 'family', expiresAtSec: now() + 3600 });

describe('hosted attachment downloads', () => {
    const servers: http.Server[] = [];
    afterEach(async () => { await Promise.all(servers.splice(0).map(server => new Promise<void>(resolve => server.close(() => resolve())))); });

    async function setup() {
        let access: AccessTokenRecord | undefined = tokenRecord();
        let linked = true;
        let scopes = ['gmail.readonly'];
        let data = bytes.toString('base64url');
        let calls = 0;
        let release: (() => void) | undefined;
        let wait: Promise<void> | undefined;
        let entered: (() => void) | undefined;
        let enteredPromise: Promise<void> | undefined;
        let heldCalls = 0;
        const optionsSeen: unknown[] = [];
        const store = {
            getAccessTokenByHash: async (hash: string) => hash === claims.accessTokenHash ? access : undefined,
            getPrincipal: async () => linked ? { id: 'p1', primarySub: 's1', accountSubs: ['s1'] } : undefined,
        } as unknown as OAuthStore;
        const cache = { getForUser: async () => ({ scopeNames: scopes, gmail: { users: { messages: { attachments: { get: async (_params: unknown, opts: unknown) => {
            calls++; optionsSeen.push(opts); if (wait) { if (++heldCalls === 4) entered?.(); await wait; } return { data: { data } };
        } } } } } }) };
        const app = express();
        app.get('/download', createDownloadHandler(key, store, cache, 'https://gmail.example/mcp', 'gmail'));
        const server = http.createServer(app);
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        servers.push(server);
        const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
        const capability = buildDownloadUrl(origin, key, claims, now() + 600).url;
        const get = (credential = new URL(capability).hash.slice(1)) => fetch(`${origin}/download`, { headers: { authorization: `Bearer ${credential}` }, redirect: 'manual' });
        return { capability, get, calls: () => calls, optionsSeen,
            revoke: () => { access = undefined; }, unlink: () => { linked = false; },
            denyScope: () => { scopes = ['gmail.send']; }, changeData: (v: string) => { data = v; },
            hold: () => { wait = new Promise<void>(resolve => { release = resolve; }); enteredPromise = new Promise<void>(resolve => { entered = resolve; }); return enteredPromise; }, release: () => release?.() };
    }

    it('returns exact bytes and safe headers through separate handler instances', async () => {
        const f = await setup();
        expect(new URL(f.capability).pathname).toBe('/download');
        const response = await f.get();
        expect(response.status).toBe(200);
        expect(Buffer.from(await response.arrayBuffer())).toEqual(bytes);
        expect(response.headers.get('content-type')).toMatch(/^application\/octet-stream/);
        expect(response.headers.get('content-disposition')).toContain('report.zip');
        expect(response.headers.get('cache-control')).toContain('no-store');
        expect(response.headers.get('x-content-type-options')).toBe('nosniff');
        expect(f.optionsSeen[0]).toMatchObject({ maxRedirects: 0, timeout: 30000 });
        const second = await setup();
        expect((await fetch(`${new URL(second.capability).origin}/download`, { headers: { authorization: `Bearer ${new URL(f.capability).hash.slice(1)}` } })).status).toBe(200);
    });

    it('refuses invalid, expired, revoked, unlinked or insufficiently scoped credentials before Gmail', async () => {
        for (const action of ['invalid', 'expired', 'revoked', 'unlinked', 'scope'] as const) {
            const f = await setup();
            let token: string | undefined;
            if (action === 'invalid') token = 'invalid';
            if (action === 'expired') token = signDownloadToken(key, claims, 120, 100_000);
            if (action === 'revoked') f.revoke();
            if (action === 'unlinked') f.unlink();
            if (action === 'scope') f.denyScope();
            const response = await f.get(token);
            expect(response.status).toBe(404);
            expect(response.headers.get('location')).toBeNull();
            expect(f.calls()).toBe(0);
        }
    });

    it('rejects mismatched attachment bytes and bounds concurrent fetches', async () => {
        const f = await setup();
        f.changeData(Buffer.alloc(2).toString('base64url'));
        expect((await f.get()).status).toBe(404);
        f.changeData(bytes.toString('base64url'));
        const entered = f.hold();
        const pending = Array.from({ length: 4 }, () => f.get());
        await entered;
        expect((await f.get()).status).toBe(503);
        f.release();
        expect((await Promise.all(pending)).map(response => response.status)).toEqual([200, 200, 200, 200]);
        const oversized = signDownloadToken(key, { ...claims, size: MAX_HOSTED_ATTACHMENT_BYTES + 1 }, now() + 60);
        expect((await f.get(oversized)).status).toBe(404);
    });
});
