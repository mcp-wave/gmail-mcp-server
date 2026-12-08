import { afterEach, describe, expect, it } from 'vitest';
import express from 'express';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createMcpServer } from '../index.js';
import { createStatelessMcpEndpoint } from './mcp-endpoint.js';
import type { PrincipalSession } from '../session.js';

const bytes = Buffer.from('PK\u0003\u0004hello');
const contentText = (result: { content: unknown }) => JSON.stringify(result.content);

describe('attachment tool over the real MCP transport', () => {
 const servers: http.Server[] = [];
 const dirs: string[] = [];
 afterEach(async () => {
  await Promise.all(servers.splice(0).map(server => new Promise<void>(resolve => server.close(() => resolve()))));
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
 });

 async function setup(hosted: boolean, accounts = 1) {
  let reads = 0;
  const gmail = { users: { messages: {
   get: async () => { reads++; return { data: { payload: { parts: [{ mimeType: 'application/zip', filename: 'report.zip', body: { attachmentId: 'a1', size: bytes.length } }] } } }; },
   attachments: { get: async () => { reads++; return { data: { data: bytes.toString('base64url') } }; } },
  } } };
  const session: PrincipalSession = {
   principalId: 'p1',
   accounts: Array.from({ length: accounts }, (_, i) => ({ sub: `s${i}`, email: `user${i}@example.test`, primary: i === 0, scopeNames: ['gmail.readonly'] })),
   getClient: () => ({ gmail, authorizedScopes: ['gmail.readonly'] }),
   ...(hosted ? { hosted: { createDownloadUrl: () => ({ url: 'https://example.test/download#fixture', expiresInSec: 60 }) } } : {}),
  };
  const app = express();
  const endpoint = createStatelessMcpEndpoint(createMcpServer, async () => session);
  app.post('/mcp', express.json(), endpoint.post);
  const server = http.createServer(app);
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  servers.push(server);
  const client = new Client({ name: 'test', version: '1' });
  await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`)));
  return { client, reads: () => reads };
 }

 it('returns a hosted capability and inline bytes without touching a server path', async () => {
  const { client, reads } = await setup(true);
  const tools = await client.listTools();
  expect(tools.tools.find(tool => tool.name === 'download_attachment')?.inputSchema.properties).toHaveProperty('returnContent');
  const rejected = await client.callTool({ name: 'download_attachment', arguments: { messageId: 'm1', attachmentId: 'a1', savePath: '/tmp' } });
  expect(rejected.isError).toBe(true);
  expect(reads()).toBe(0);
  const link = await client.callTool({ name: 'download_attachment', arguments: { messageId: 'm1', attachmentId: 'a1' } });
  expect(contentText(link)).toContain('https://example.test/download#fixture');
  const inline = await client.callTool({ name: 'download_attachment', arguments: { messageId: 'm1', attachmentId: 'a1', returnContent: true } });
  expect(contentText(inline)).toContain(bytes.toString('base64'));
  const missing = await client.callTool({ name: 'download_attachment', arguments: { messageId: 'm1', attachmentId: 'unknown' } });
  expect(missing.isError).toBe(true);
  await client.close();
 });

 it('requires an account in a multi-account session before fetching', async () => {
  const { client, reads } = await setup(true, 2);
  const result = await client.callTool({ name: 'download_attachment', arguments: { messageId: 'm1', attachmentId: 'a1' } });
  expect(contentText(result)).toContain('explicit account');
  expect(reads()).toBe(0);
  const selected = await client.callTool({ name: 'download_attachment', arguments: { messageId: 'm1', attachmentId: 'a1', account: 'user1@example.test' } });
  expect(contentText(selected)).toContain('download#fixture');
  await client.close();
 });

 it('keeps local file output for a stdio-style session', async () => {
  const { client } = await setup(false);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gmail-attachment-test-')); dirs.push(dir);
  const result = await client.callTool({ name: 'download_attachment', arguments: { messageId: 'm1', attachmentId: 'a1', savePath: dir } });
  expect(contentText(result)).toContain('Attachment downloaded successfully');
  expect(fs.readFileSync(path.join(dir, 'report.zip'))).toEqual(bytes);
  await client.close();
 });
});
