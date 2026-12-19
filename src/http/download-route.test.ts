import { afterEach, describe, expect, it, vi } from 'vitest';
import crypto from 'node:crypto';
import express from 'express';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { EventEmitter } from 'node:events';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createMcpServer } from '../index.js';
import { createDownloadHandler } from './download-route.js';
import { buildDownloadUrl, MAX_HOSTED_ATTACHMENT_BYTES, signDownloadToken } from './download-url.js';
import type { AccessTokenRecord, OAuthStore } from './store.js';

const key = crypto.randomBytes(32);
const now = () => Math.floor(Date.now() / 1000);
const bytes = Buffer.from('PK\u0003\u0004fixture');
const claims = { principalId: 'p1', sub: 's1', membershipVersion: 0, accessTokenHash: 'a'.repeat(64), messageId: 'm1', attachmentId: 'a1', filename: '../report.zip', mimeType: 'application/zip', size: bytes.length };
const tokenRecord = () => ({ clientId: 'client', principalId: 'p1', mcpScope: 'gmail', resource: 'https://gmail.example/mcp', familyId: 'family', expiresAtSec: now() + 3600 });

describe('hosted attachment downloads', () => {
    const servers: http.Server[] = [];
    afterEach(async () => { await Promise.all(servers.splice(0).map(server => new Promise<void>(resolve => server.close(() => resolve())))); });

    async function setup() {
        let access: AccessTokenRecord | undefined = tokenRecord();
        let linked = true;
        let version = 0;
        let scopes = ['gmail.readonly'];
        let data = bytes.toString('base64url');
        let calls = 0;
        let release: (() => void) | undefined;
        let wait: Promise<void> | undefined;
        let entered: (() => void) | undefined;
        let enteredPromise: Promise<void> | undefined;
        let heldCalls = 0;
        let holdCount = 4;
        const optionsSeen: unknown[] = [];
        const store = {
            getAccessTokenByHash: async (hash: string) => hash === claims.accessTokenHash ? access : undefined,
            getPrincipal: async () => linked ? { id: 'p1', primarySub: 's1', accountSubs: ['s1'], membershipVersion: version } : undefined,
        } as unknown as OAuthStore;
        const cache = { getForUser: async () => ({ scopeNames: scopes, gmail: { users: { messages: { attachments: { get: async (_params: unknown, opts: unknown) => {
            calls++; optionsSeen.push(opts); if (wait) { if (++heldCalls === holdCount) entered?.(); await wait; } return { data: { data } };
        } } } } } }) };
        const app = express();
        app.get('/download', createDownloadHandler(key, store, cache, 'https://gmail.example:443/mcp', 'gmail'));
        const server = http.createServer(app);
        await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
        servers.push(server);
        const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
        const capability = buildDownloadUrl(origin, key, claims, now() + 600).url;
        const get = (credential = new URL(capability).hash.slice(1), scheme = 'Bearer') => fetch(`${origin}/download`, { headers: { authorization: `${scheme} ${credential}` }, redirect: 'manual' });
        return { capability, get, calls: () => calls, optionsSeen,
            revoke: () => { access = undefined; }, unlink: () => { linked = false; },
            relink: () => { linked = true; version++; },
            denyScope: () => { scopes = ['gmail.send']; }, changeData: (v: string) => { data = v; },
            hold: (count = 4) => { holdCount = count; wait = new Promise<void>(resolve => { release = resolve; }); enteredPromise = new Promise<void>(resolve => { entered = resolve; }); return enteredPromise; }, release: () => release?.() };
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

    it('accepts case-insensitive bearer schemes and invalidates a capability after relink', async () => {
        const f = await setup();
        expect((await f.get(undefined, 'bearer')).status).toBe(200);
        f.unlink();
        f.relink();
        expect((await f.get()).status).toBe(404);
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

    it('shares capacity between hosted MCP fetches and HTTP redemptions', async () => {
        const f = await setup();
        let entered!: () => void;
        let release!: () => void;
        const fetching = new Promise<void>(resolve => { entered = resolve; });
        const held = new Promise<void>(resolve => { release = resolve; });
        const read = vi.fn(async () => {
            if (read.mock.calls.length === 1) { entered(); await held; }
            return { data: { size: bytes.length, data: bytes.toString('base64url') } };
        });
        const gmail = { users: { messages: { attachments: { get: read }, get: async () => ({ data: {} }) } } };
        const server = createMcpServer(() => ({
            principalId: 'p1', accounts: [{ sub: 's1', email: 'account@example.test', primary: true, scopeNames: ['gmail.readonly'] }],
            getClient: () => ({ gmail, authorizedScopes: ['gmail.readonly'] }),
            hosted: { createDownloadUrl: () => ({ url: f.capability, expiresInSec: 60 }) },
        }));
        const client = new Client({ name: 'test', version: '1' });
        const [a, b] = InMemoryTransport.createLinkedPair();
        await server.connect(a);
        await client.connect(b);
        const download = (returnContent = false) => client.callTool({
            name: 'download_attachment', arguments: { messageId: 'm1', attachmentId: 'a1', returnContent },
        });
        const mint = download();
        await fetching;
        const busy = f.hold(3);
        const pending = Array.from({ length: 3 }, () => f.get());
        await busy;
        try {
            expect((await download()).isError).toBe(true);
            expect((await download(true)).isError).toBe(true);
            expect(read).toHaveBeenCalledTimes(1);
            release();
            expect((await mint).isError).not.toBe(true);
            expect((await download()).isError).not.toBe(true);
        } finally {
            release();
            f.release();
            await Promise.all([mint, ...pending]);
            await client.close();
            await server.close();
        }
    });

    it('holds response slots until slow clients finish or close', async () => {
        vi.useFakeTimers();
        try {
        const store = {
            getAccessTokenByHash: async () => tokenRecord(),
            getPrincipal: async () => ({ id: 'p1', primarySub: 's1', accountSubs: ['s1'] }),
        } as unknown as OAuthStore;
        const cache = { getForUser: async () => ({ scopeNames: ['gmail.readonly'], gmail: { users: { messages: { attachments: {
            get: async () => ({ data: { data: bytes.toString('base64url') } }),
        } } } } }) };
        const handler = createDownloadHandler(key, store, cache, 'https://gmail.example/mcp', 'gmail');
        const capability = buildDownloadUrl('https://gmail.example', key, claims, now() + 600).url;
        const req = { get: () => `Bearer ${new URL(capability).hash.slice(1)}` } as any;
        const response = () => Object.assign(new EventEmitter(), {
            statusCode: 200, writableEnded: false, destroyed: false,
            set() { return this; }, status(code: number) { this.statusCode = code; return this; },
            type() { return this; }, send() { this.writableEnded = true; return this; },
            destroy() { this.destroyed = true; this.emit('close'); },
        });
        const slow = Array.from({ length: 4 }, response);
        await Promise.all(slow.map(res => handler(req, res as any, () => {})));
        const blocked = response();
        await handler(req, blocked as any, () => {});
        expect(blocked.statusCode).toBe(503);
        slow[0].emit('finish');
        const next = response();
        await handler(req, next as any, () => {});
        expect(next.statusCode).toBe(200);
        await vi.advanceTimersByTimeAsync(60_000);
        expect([...slow.slice(1), next].every(res => res.destroyed)).toBe(true);
        const afterDeadline = response();
        await handler(req, afterDeadline as any, () => {});
        expect(afterDeadline.statusCode).toBe(200);
        afterDeadline.emit('close');
        } finally {
            vi.useRealTimers();
        }
    });
});
