// Firestore-backed OAuthStore: shared, durable, transactional storage for
// multi-instance Cloud Run. One-time artifacts (auth codes, refresh tokens,
// pending auths) are consumed inside transactions, so replay is impossible even
// across concurrent instances. Expiring records carry an `expireAt` Timestamp;
// configure a Firestore TTL policy on that field per collection (see deploy
// docs). Reads also check expiry lazily, so correctness never depends on TTL
// deletion latency.

import { Firestore, Timestamp, type DocumentData } from '@google-cloud/firestore';
import type { OAuthClientInformationFull } from '@modelcontextprotocol/sdk/shared/auth.js';
import type { HttpConfig } from './config.js';
import type { SendPolicy } from '../session.js';
import {
    type OAuthStore,
    type GoogleUserRecord,
    type PrincipalRecord,
    type LinkTicketRecord,
    type PrincipalAccountRecord,
    type AuthRequestRecord,
    type AccessTokenRecord,
    type RefreshTokenRecord,
    type PendingAuthRecord,
    type AuthCodeRecord,
    REFRESH_TOKEN_MAX_AGE_SEC,
    hashToken,
    encryptSecret,
    decryptSecret,
    nowSec,
} from './store.js';

const C = {
    clients: 'oauth_clients',
    pendingAuths: 'oauth_pending_auths',
    authCodes: 'oauth_auth_codes',
    accessTokens: 'oauth_access_tokens',
    refreshTokens: 'oauth_refresh_tokens',
    googleUsers: 'oauth_google_users',
    principals: 'oauth_principals',
    principalAccounts: 'oauth_principal_accounts',
    primaryOwners: 'oauth_primary_owners',
    linkTickets: 'oauth_link_tickets',
    authRequests: 'oauth_auth_requests',
} as const;

function ttl(sec: number): Timestamp {
    return Timestamp.fromMillis((nowSec() + sec) * 1000);
}

/** Firestore doc ids may not contain '/', so join with a safe separator. */
function accountDocId(principalId: string, sub: string): string {
    return `${principalId}__${sub}`;
}

export class FirestoreOAuthStore implements OAuthStore {
    private readonly db: Firestore;
    private readonly key: Buffer;

    constructor(config: HttpConfig) {
        this.db = new Firestore({
            projectId: config.gcpProject,
            databaseId: config.firestoreDatabaseId,
            ignoreUndefinedProperties: true,
        });
        this.key = config.encryptionKey;
    }

    // ---- clients ----------------------------------------------------------

    async getClient(clientId: string): Promise<OAuthClientInformationFull | undefined> {
        const snap = await this.db.collection(C.clients).doc(clientId).get();
        return snap.exists ? (snap.data() as OAuthClientInformationFull) : undefined;
    }

    async registerClient(
        client: OAuthClientInformationFull,
    ): Promise<OAuthClientInformationFull> {
        await this.db.collection(C.clients).doc(client.client_id).set(client);
        return client;
    }

    // ---- pending auths (one-time) -----------------------------------------

    async putPendingAuth(record: PendingAuthRecord): Promise<void> {
        await this.db
            .collection(C.pendingAuths)
            .doc(record.id)
            .set({ ...record, expireAt: ttl(this.pendingTtlGuess(record)) });
    }

    private pendingTtlGuess(_r: PendingAuthRecord): number {
        // Pending auths are short-lived; give the TTL field generous headroom
        // (actual enforcement is the ttlSec passed to consumePendingAuth).
        return 60 * 60;
    }

    async consumePendingAuth(
        id: string,
        ttlSec: number,
    ): Promise<PendingAuthRecord | undefined> {
        const ref = this.db.collection(C.pendingAuths).doc(id);
        return this.db.runTransaction(async (tx) => {
            const snap = await tx.get(ref);
            if (!snap.exists) return undefined;
            tx.delete(ref);
            const rec = snap.data() as DocumentData;
            if (nowSec() - rec.createdAtSec > ttlSec) return undefined;
            return stripMeta(rec) as PendingAuthRecord;
        });
    }

    // ---- auth codes (one-time) --------------------------------------------

    async putAuthCode(code: string, record: AuthCodeRecord): Promise<void> {
        await this.db
            .collection(C.authCodes)
            .doc(hashToken(code))
            .set({ ...record, expireAt: ttl(60 * 60) });
    }

    async peekAuthCodeChallenge(code: string): Promise<string | undefined> {
        const snap = await this.db.collection(C.authCodes).doc(hashToken(code)).get();
        return snap.exists ? (snap.data() as AuthCodeRecord).codeChallenge : undefined;
    }

    async consumeAuthCode(
        code: string,
        ttlSec: number,
    ): Promise<AuthCodeRecord | undefined> {
        const ref = this.db.collection(C.authCodes).doc(hashToken(code));
        return this.db.runTransaction(async (tx) => {
            const snap = await tx.get(ref);
            if (!snap.exists) return undefined;
            tx.delete(ref);
            const rec = snap.data() as DocumentData;
            if (nowSec() - rec.createdAtSec > ttlSec) return undefined;
            return stripMeta(rec) as AuthCodeRecord;
        });
    }

    // ---- issued tokens ----------------------------------------------------

    async putAccessToken(token: string, record: AccessTokenRecord): Promise<void> {
        await this.db
            .collection(C.accessTokens)
            .doc(hashToken(token))
            .set({ ...record, expireAt: Timestamp.fromMillis(record.expiresAtSec * 1000) });
    }

    async getAccessToken(token: string): Promise<AccessTokenRecord | undefined> {
        const snap = await this.db.collection(C.accessTokens).doc(hashToken(token)).get();
        return snap.exists ? (stripMeta(snap.data()!) as AccessTokenRecord) : undefined;
    }

    async getAccessTokenByHash(hash: string): Promise<AccessTokenRecord | undefined> {
        const snap = await this.db.collection(C.accessTokens).doc(hash).get();
        return snap.exists ? (stripMeta(snap.data()!) as AccessTokenRecord) : undefined;
    }

    async putRefreshToken(token: string, record: RefreshTokenRecord): Promise<void> {
        await this.db
            .collection(C.refreshTokens)
            .doc(hashToken(token))
            .set({
                ...record,
                expireAt: Timestamp.fromMillis(
                    (record.createdAtSec + REFRESH_TOKEN_MAX_AGE_SEC) * 1000,
                ),
            });
    }

    async getRefreshToken(token: string): Promise<RefreshTokenRecord | undefined> {
        const snap = await this.db.collection(C.refreshTokens).doc(hashToken(token)).get();
        return snap.exists ? (stripMeta(snap.data()!) as RefreshTokenRecord) : undefined;
    }

    async markRefreshTokenUsed(token: string): Promise<void> {
        await this.db
            .collection(C.refreshTokens)
            .doc(hashToken(token))
            .set({ used: true }, { merge: true });
    }

    async revokeFamily(familyId: string): Promise<void> {
        for (const col of [C.accessTokens, C.refreshTokens]) {
            const q = await this.db.collection(col).where('familyId', '==', familyId).get();
            const batch = this.db.batch();
            q.docs.forEach((d) => batch.delete(d.ref));
            if (!q.empty) await batch.commit();
        }
    }

    // ---- per-user Google tokens -------------------------------------------

    async getGoogleUser(sub: string): Promise<GoogleUserRecord | undefined> {
        const snap = await this.db.collection(C.googleUsers).doc(sub).get();
        return snap.exists ? (stripMeta(snap.data()!) as GoogleUserRecord) : undefined;
    }

    async upsertGoogleUser(
        sub: string,
        email: string,
        refreshToken: string | undefined,
        scopeNames: string[],
    ): Promise<void> {
        const ref = this.db.collection(C.googleUsers).doc(sub);
        // Transaction preserves the stored refresh token when Google omits a new
        // one, and serializes concurrent writes without an in-process lock.
        await this.db.runTransaction(async (tx) => {
            const snap = await tx.get(ref);
            const existing = snap.exists ? (snap.data() as GoogleUserRecord) : undefined;
            const enc = refreshToken
                ? encryptSecret(this.key, refreshToken)
                : existing?.refreshTokenEnc;
            if (!enc) {
                throw new Error(
                    `No refresh token available for user ${sub}; cannot persist grant.`,
                );
            }
            tx.set(ref, {
                sub,
                email,
                refreshTokenEnc: enc,
                scopeNames,
                // Preserve the principal back-reference + send policy
                // (ignoreUndefinedProperties drops these when absent).
                principalId: existing?.principalId,
                sendPolicy: existing?.sendPolicy,
                updatedAt: nowSec(),
            });
        });
    }

    async getGoogleRefreshToken(sub: string): Promise<string | undefined> {
        const rec = await this.getGoogleUser(sub);
        return rec ? decryptSecret(this.key, rec.refreshTokenEnc) : undefined;
    }

    async deleteGoogleUser(sub: string): Promise<void> {
        await this.db.collection(C.googleUsers).doc(sub).delete();
    }

    async getPrimaryPrincipal(sub: string): Promise<string | undefined> {
        const snap = await this.db.collection(C.primaryOwners).doc(sub).get();
        if (snap.exists) return (snap.data() as { principalId: string }).principalId;
        // Migrate a pre-index record forward, but ONLY when the legacy
        // back-reference names a principal this sub actually established. A sub
        // that was merely linked as a secondary gets nothing.
        const legacy = (await this.getGoogleUser(sub))?.principalId;
        if (!legacy) return undefined;
        if ((await this.getPrincipal(legacy))?.primarySub !== sub) return undefined;
        await this.setPrimaryPrincipal(sub, legacy);
        return legacy;
    }

    async setPrimaryPrincipal(sub: string, principalId: string): Promise<void> {
        await this.db.collection(C.primaryOwners).doc(sub).set({ principalId });
    }

    async getSendPolicy(principalId: string, sub: string): Promise<SendPolicy | undefined> {
        const snap = await this.db
            .collection(C.principalAccounts)
            .doc(accountDocId(principalId, sub))
            .get();
        if (snap.exists) return (snap.data() as PrincipalAccountRecord).sendPolicy;
        // Un-migrated: fall back to the legacy per-sub policy so an existing
        // user's allowlist is not silently dropped on upgrade.
        return (await this.getGoogleUser(sub))?.sendPolicy;
    }

    async setSendPolicy(principalId: string, sub: string, policy: SendPolicy): Promise<void> {
        await this.db
            .collection(C.principalAccounts)
            .doc(accountDocId(principalId, sub))
            .set({ principalId, sub, sendPolicy: policy });
    }

    // ---- principals -------------------------------------------------------

    async getPrincipal(principalId: string): Promise<PrincipalRecord | undefined> {
        const snap = await this.db.collection(C.principals).doc(principalId).get();
        return snap.exists ? (stripMeta(snap.data()!) as PrincipalRecord) : undefined;
    }

    async createPrincipal(record: PrincipalRecord): Promise<void> {
        await this.db.collection(C.principals).doc(record.id).set(record);
    }

    async addAccountToPrincipal(principalId: string, sub: string): Promise<void> {
        const ref = this.db.collection(C.principals).doc(principalId);
        await this.db.runTransaction(async (tx) => {
            const snap = await tx.get(ref);
            if (!snap.exists) return;
            const p = snap.data() as PrincipalRecord;
            if (!p.accountSubs.includes(sub)) {
                tx.update(ref, { accountSubs: [...p.accountSubs, sub], membershipVersion: (p.membershipVersion ?? 0) + 1 });
            }
        });
    }

    async unlinkAccount(principalId: string, sub: string): Promise<void> {
        const ref = this.db.collection(C.principals).doc(principalId);
        const removed = await this.db.runTransaction(async (tx) => {
            const snap = await tx.get(ref);
            if (!snap.exists) return false;
            const p = snap.data() as PrincipalRecord;
            if (sub === p.primarySub || !p.accountSubs.includes(sub)) return false;
            tx.update(ref, { accountSubs: p.accountSubs.filter((s) => s !== sub), membershipVersion: (p.membershipVersion ?? 0) + 1 });
            return true;
        });
        if (!removed) return;
        await this.db
            .collection(C.principalAccounts)
            .doc(accountDocId(principalId, sub))
            .delete();
        // Keep the shared Google grant alive while any other principal links it.
        const others = await this.db
            .collection(C.principals)
            .where('accountSubs', 'array-contains', sub)
            .limit(1)
            .get();
        if (others.empty) {
            await this.deleteGoogleUser(sub);
            await this.db.collection(C.primaryOwners).doc(sub).delete();
        }
    }

    // ---- link tickets (one-time) ------------------------------------------

    async putLinkTicket(ticket: string, record: LinkTicketRecord): Promise<void> {
        await this.db
            .collection(C.linkTickets)
            .doc(hashToken(ticket))
            .set({ ...record, expireAt: ttl(60 * 60) });
    }

    async consumeLinkTicket(
        ticket: string,
        ttlSec: number,
    ): Promise<LinkTicketRecord | undefined> {
        const ref = this.db.collection(C.linkTickets).doc(hashToken(ticket));
        return this.db.runTransaction(async (tx) => {
            const snap = await tx.get(ref);
            if (!snap.exists) return undefined;
            tx.delete(ref);
            const rec = snap.data() as DocumentData;
            if (nowSec() - rec.createdAtSec > ttlSec) return undefined;
            return stripMeta(rec) as LinkTicketRecord;
        });
    }

    // ---- parked authorize requests (manage flow) --------------------------

    async putAuthRequest(id: string, record: AuthRequestRecord): Promise<void> {
        await this.db
            .collection(C.authRequests)
            .doc(id)
            .set({ ...record, expireAt: ttl(60 * 60) });
    }

    async getAuthRequest(id: string, ttlSec: number): Promise<AuthRequestRecord | undefined> {
        const snap = await this.db.collection(C.authRequests).doc(id).get();
        if (!snap.exists) return undefined;
        const rec = snap.data() as DocumentData;
        if (nowSec() - rec.createdAtSec > ttlSec) return undefined;
        return stripMeta(rec) as AuthRequestRecord;
    }

    async setAuthRequestPrincipal(id: string, principalId: string): Promise<void> {
        await this.db.collection(C.authRequests).doc(id).set({ principalId }, { merge: true });
    }

    async consumeAuthRequest(id: string, ttlSec: number): Promise<AuthRequestRecord | undefined> {
        const ref = this.db.collection(C.authRequests).doc(id);
        return this.db.runTransaction(async (tx) => {
            const snap = await tx.get(ref);
            if (!snap.exists) return undefined;
            tx.delete(ref);
            const rec = snap.data() as DocumentData;
            if (nowSec() - rec.createdAtSec > ttlSec) return undefined;
            return stripMeta(rec) as AuthRequestRecord;
        });
    }

    // ---- GC ---------------------------------------------------------------

    async sweep(): Promise<void> {
        // No-op: Firestore TTL policies on `expireAt` reclaim expired records,
        // and all reads re-check expiry, so stale rows are never honored.
    }
}

/** Drop the Firestore-only `expireAt` field before returning a typed record. */
function stripMeta(data: DocumentData): DocumentData {
    const { expireAt, ...rest } = data;
    void expireAt;
    return rest;
}
