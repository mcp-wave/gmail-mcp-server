import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import type { PrincipalSession } from '../session.js';
import { hashToken } from './store.js';
import { buildDownloadUrl } from './download-url.js';

/** Bind a hosted capability to the access grant authenticated on this MCP request. */
export function hostedAttachmentContext(baseUrl: string, key: Buffer, principalId: string, auth: AuthInfo | undefined, membershipVersion = 0): NonNullable<PrincipalSession['hosted']> {
    if (!auth || typeof auth.token !== 'string' || !Number.isSafeInteger(auth.expiresAt)) return {};
    const tokenHash = hashToken(auth.token);
    const expiresAt = auth.expiresAt!;
    return { createDownloadUrl: (sub, spec) => buildDownloadUrl(baseUrl, key, {
        ...spec, principalId, sub, accessTokenHash: tokenHash, membershipVersion,
    }, expiresAt) };
}
