import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import express from 'express';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { requireBearerAuth } from '@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createMcpServer } from '../index.js';
import type { PrincipalSession } from '../session.js';
import { createStatelessMcpEndpoint } from './mcp-endpoint.js';
import { hostedAttachmentContext } from './download-session.js';
import { verifyDownloadToken } from './download-url.js';
import { hashToken } from './store.js';
import { createDownloadHandler } from './download-route.js';
import type { OAuthStore } from './store.js';

describe('hosted attachment authentication context', () => {
 it('binds a capability to the bearer that reached the actual MCP handler', async () => {
  const key = crypto.randomBytes(32), bearer = 'fixture-bearer-token';
  const gmail = { users: { messages: {
   get: async () => ({ data: { payload: { body: { attachmentId: 'a1', size: 3 }, filename: 'a.txt', mimeType: 'text/plain' } } }),
   attachments: { get: async () => ({ data: { size: 3, data: Buffer.from('abc').toString('base64url') } }) },
  } } };
  const base: PrincipalSession = { principalId: 'p1', accounts: [{ sub: 's1', email: 'user@example.test', primary: true, scopeNames: ['gmail.readonly'] }], getClient: () => ({ gmail, authorizedScopes: ['gmail.readonly'] }) };
  const app = express();
  const auth = requireBearerAuth({ verifier: { verifyAccessToken: async token => ({ token, clientId: 'client', scopes: ['gmail'], expiresAt: Math.floor(Date.now() / 1000) + 300, extra: { principalId: 'p1' } }) } });
  const endpoint = createStatelessMcpEndpoint(createMcpServer, extra => ({ ...base, hosted: hostedAttachmentContext('https://gmail.example', key, 'p1', extra?.authInfo) }));
  const store = {
   getAccessTokenByHash: async (hash: string) => hash === hashToken(bearer) ? { principalId: 'p1', resource: 'https://gmail.example/mcp', mcpScope: 'gmail', expiresAtSec: Math.floor(Date.now() / 1000) + 300 } : undefined,
   getPrincipal: async () => ({ id: 'p1', primarySub: 's1', accountSubs: ['s1'] }),
  } as unknown as OAuthStore;
  app.get('/download', createDownloadHandler(key, store, { getForUser: async () => ({ gmail, scopeNames: ['gmail.readonly'] }) }, 'https://gmail.example/mcp', 'gmail'));
  app.post('/mcp', auth, express.json(), endpoint.post);
  const server = http.createServer(app);
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const client = new Client({ name: 'test', version: '1' });
  try {
   await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`), { requestInit: { headers: { authorization: `Bearer ${bearer}` } } }));
   const result = await client.callTool({ name: 'download_attachment', arguments: { messageId: 'm1', attachmentId: 'a1' } });
   const content = result.content;
   expect(Array.isArray(content)).toBe(true);
   const first = Array.isArray(content) ? content[0] : null;
   expect(first && typeof first === 'object' && 'text' in first && typeof first.text === 'string').toBe(true);
   const text = first && typeof first === 'object' && 'text' in first && typeof first.text === 'string' ? first.text : '';
   const link = text.match(/Capability: (https:\/\/[^\s]+)/)?.[1];
   expect(link).toBeDefined();
   const parsed = new URL(link!);
   expect(parsed.pathname).toBe('/download');
   expect(verifyDownloadToken(key, parsed.hash.slice(1))).toMatchObject({ principalId: 'p1', sub: 's1', accessTokenHash: hashToken(bearer), messageId: 'm1', attachmentId: 'a1', size: 3 });
  const response = await fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/download`, { headers: { authorization: `Bearer ${parsed.hash.slice(1)}` } });
  expect(response.status).toBe(200);
  expect(Buffer.from(await response.arrayBuffer())).toEqual(Buffer.from('abc'));
  } finally {
   await client.close();
   await new Promise<void>(resolve => server.close(() => resolve()));
  }
 });
});
