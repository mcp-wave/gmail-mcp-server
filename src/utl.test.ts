/**
 * Tests for email message construction in utl.ts.
 */

import { describe, it, expect } from 'vitest';
import { createEmailMessage, createEmailWithNodemailer, resolveBodyParts } from './utl.js';
import type { SignatureParts } from './signature.js';
import { SIGNATURE_MARKER, wrapSignatureHtml } from './signature.js';

// Helper: extract a header value from a raw MIME message string
function getHeader(raw: string, headerName: string): string | null {
 const regex = new RegExp(`^${headerName}:\\s*(.+)$`, 'mi');
 const match = raw.match(regex);
 return match ? match[1].trim() : null;
}

describe('Email threading headers', () => {
 it('uses separate references field when provided', () => {
  const args = {
   to: ['test@example.com'],
   subject: 'Re: Thread test',
   body: 'Reply body',
   inReplyTo: '<msg3@example.com>',
   references: '<msg1@example.com> <msg2@example.com> <msg3@example.com>',
  };
  const raw = createEmailMessage(args);

  expect(getHeader(raw, 'References')).toBe(
   '<msg1@example.com> <msg2@example.com> <msg3@example.com>'
  );
  expect(getHeader(raw, 'In-Reply-To')).toBe('<msg3@example.com>');
 });

 it('falls back to inReplyTo when references is absent', () => {
  const args = {
   to: ['test@example.com'],
   subject: 'Re: Fallback test',
   body: 'Reply body',
   inReplyTo: '<single@example.com>',
  };
  const raw = createEmailMessage(args);

  expect(getHeader(raw, 'References')).toBe('<single@example.com>');
 });

 it('has no threading headers on new emails', () => {
  const args = {
   to: ['test@example.com'],
   subject: 'New email',
   body: 'Fresh email body',
  };
  const raw = createEmailMessage(args);

  expect(getHeader(raw, 'References')).toBeNull();
  expect(getHeader(raw, 'In-Reply-To')).toBeNull();
 });
});

describe('Draft MIME identity', () => {
 const baseArgs = {
  to: ['draft-recipient@example.com'],
  subject: 'Stored draft',
  body: 'Rewritten body',
  rfcMessageId: '<draft-message@example.com>',
  date: 'Wed, 15 Oct 2026 09:00:00 +0000',
 };

 it('preserves a stored RFC Message-ID and Date in the manual MIME builder', () => {
  const raw = createEmailMessage(baseArgs);

  expect(getHeader(raw, 'Message-ID')).toBe(baseArgs.rfcMessageId);
  expect(getHeader(raw, 'Date')).toBe(baseArgs.date);
 });

 it('keeps the full stored reply reference chain when the body changes', () => {
  const references = '<root@example.com> <parent@example.com> <previous@example.com>';
  const raw = createEmailMessage({
   ...baseArgs,
   inReplyTo: '<previous@example.com>',
   references,
  });

  expect(getHeader(raw, 'In-Reply-To')).toBe('<previous@example.com>');
  expect(getHeader(raw, 'References')).toBe(references);
 });

 it('preserves identity through Nodemailer when the revised draft has an inline attachment', async () => {
  const raw = await createEmailWithNodemailer({
   ...baseArgs,
   attachments: [{ filename: 'note.txt', content: 'aGVsbG8=' }],
  });

  expect(getHeader(raw, 'Message-ID')).toBe(baseArgs.rfcMessageId);
  expect(getHeader(raw, 'Date')).toBe(baseArgs.date);
  expect(raw).toMatch(/Content-Disposition: attachment; filename="?note\.txt"?/);
 });

 it('strips CRLF injection attempts from preserved identity headers', () => {
  const raw = createEmailMessage({
   ...baseArgs,
   rfcMessageId: '<draft-message@example.com>\r\nBcc: injected@example.com',
   date: 'Wed, 15 Oct 2026 09:00:00 +0000\r\nX-Injected: true',
  });

  expect(getHeader(raw, 'Message-ID')).toBe('<draft-message@example.com>Bcc: injected@example.com');
  expect(getHeader(raw, 'Date')).toBe('Wed, 15 Oct 2026 09:00:00 +0000X-Injected: true');
  expect(raw).not.toContain('\r\nBcc: injected@example.com');
  expect(raw).not.toContain('\r\nX-Injected: true');
 });
});

describe('HTML by default', () => {
 const baseArgs = {
  to: ['a@example.com'],
  subject: 'S',
  body: 'Hi **there**\n\n- one\n- two',
 };

 it('renders Markdown to a multipart/alternative message when only body is given', () => {
  const raw = createEmailMessage({ ...baseArgs });

  expect(getHeader(raw, 'Content-Type')).toMatch(/^multipart\/alternative; boundary=/);
  expect(raw).toContain('Content-Type: text/plain; charset=UTF-8');
  expect(raw).toContain('Content-Type: text/html; charset=UTF-8');
  expect(raw).toContain('<strong>there</strong>');
  expect(raw).toContain('<ul>');
  // The text part keeps the raw Markdown source
  expect(raw).toContain('Hi **there**');
 });

 it('sends plain text only when mimeType is text/plain', () => {
  const raw = createEmailMessage({ ...baseArgs, mimeType: 'text/plain' });

  expect(getHeader(raw, 'Content-Type')).toBe('text/plain; charset=UTF-8');
  expect(raw).not.toContain('text/html');
  expect(raw).toContain('Hi **there**');
 });

 it('uses a supplied htmlBody verbatim instead of rendering the Markdown', () => {
  const raw = createEmailMessage({ ...baseArgs, htmlBody: '<p>hand written</p>' });

  expect(getHeader(raw, 'Content-Type')).toMatch(/^multipart\/alternative; boundary=/);
  expect(raw).toContain('<p>hand written</p>');
  expect(raw).not.toContain('<strong>');
 });

 it('sends HTML only when mimeType is text/html', () => {
  const raw = createEmailMessage({ ...baseArgs, mimeType: 'text/html' });

  expect(getHeader(raw, 'Content-Type')).toBe('text/html; charset=UTF-8');
  expect(raw).toContain('<strong>there</strong>');
  expect(raw).not.toContain('boundary=');
 });

 it('falls back to a single plain part when the body is blank', () => {
  const raw = createEmailMessage({ ...baseArgs, body: '   ' });

  expect(getHeader(raw, 'Content-Type')).toBe('text/plain; charset=UTF-8');
  expect(raw).not.toContain('text/html');
 });
});

describe('resolveBodyParts', () => {
 const body = 'Hi **there**\n\n- one\n- two';

 it('defaults to multipart/alternative with rendered HTML', () => {
  const resolved = resolveBodyParts({ body });

  expect(resolved.mimeType).toBe('multipart/alternative');
  expect(resolved.text).toBe(body);
  expect(resolved.html).toContain('<strong>there</strong>');
 });

 it('returns text only for mimeType text/plain', () => {
  const resolved = resolveBodyParts({ body, mimeType: 'text/plain' });

  expect(resolved).toEqual({ mimeType: 'text/plain', text: body });
 });

 it('prefers a supplied htmlBody over rendered Markdown', () => {
  const resolved = resolveBodyParts({ body, htmlBody: '<p>hand written</p>' });

  expect(resolved.mimeType).toBe('multipart/alternative');
  expect(resolved.html).toBe('<p>hand written</p>');
 });

 it('returns html only for mimeType text/html', () => {
  const resolved = resolveBodyParts({ body, mimeType: 'text/html' });

  expect(resolved.mimeType).toBe('text/html');
  expect(resolved.text).toBeUndefined();
  expect(resolved.html).toContain('<strong>there</strong>');
 });

 it('degrades to a single plain part for a blank body', () => {
  const resolved = resolveBodyParts({ body: '   ' });

  expect(resolved).toEqual({ mimeType: 'text/plain', text: '   ' });
 });
});
describe('Email signatures', () => {
 const signature: SignatureParts = {
  text: '-- \nJane Doe\nAcme Corp',
  html: '<p>-- <br><b>Jane Doe</b><br>Acme Corp</p>',
 };
 // Counting copies is the whole point of these tests, so every one of them uses this.
 const occurrences = (haystack: string, needle: string) => haystack.split(needle).length - 1;

 it('carries the signature in both text and HTML parts of a default multipart message', () => {
  const raw = createEmailMessage(
   { to: ['a@example.com'], subject: 'S', body: 'Hello world' },
   signature,
  );

  expect(getHeader(raw, 'Content-Type')).toMatch(/^multipart\/alternative; boundary=/);
  expect(raw).toContain('Content-Type: text/plain; charset=UTF-8');
  expect(raw).toContain('Content-Type: text/html; charset=UTF-8');
  expect(raw).toContain('Hello world\n\n-- \nJane Doe\nAcme Corp');
  expect(raw).toContain(wrapSignatureHtml(signature.html));
  expect(raw).toContain('<div><br></div>');
 });

 it('omitting the signature argument produces exactly the unsigned message', () => {
  // The multipart boundary is randomised per call, so it has to be normalised
  // away before two builds of the same message can be compared.
  const stripBoundary = (raw: string) => raw.replace(/----=_NextPart_[a-z0-9]+/g, 'BOUNDARY');
  const args = { to: ['a@example.com'], subject: 'Test Subject', body: 'Hello world' };
  const rawWithoutArg = createEmailMessage(args);
  const rawWithNull = createEmailMessage(args, null);
  const rawWithUndefined = createEmailMessage(args, undefined);

  expect(rawWithoutArg).not.toContain(SIGNATURE_MARKER);
  expect(rawWithoutArg).toContain('Hello world');
  expect(rawWithoutArg).not.toContain('<div><br></div>');
  expect(stripBoundary(rawWithNull)).toBe(stripBoundary(rawWithoutArg));
  expect(stripBoundary(rawWithUndefined)).toBe(stripBoundary(rawWithoutArg));

  const resolved = resolveBodyParts({ body: 'Hello world' });
  expect(resolved.text).toBe('Hello world');
  expect(resolved.html).not.toContain(SIGNATURE_MARKER);
 });

 it('keeps a short signature in words, prose and quoted replies in both MIME parts', () => {
  const short = { text: 'Sam', html: 'Sam' };
  const body = 'Samantha, ask Sam about this.  \nSam\ncan help.\n\n> Sam\n> Earlier message';
  const signed = resolveBodyParts({ body }, short);
  expect(signed.text).toBe(`${body}\n\nSam`);
  expect(signed.html).toContain('Samantha, ask Sam about this.');
  expect(signed.html).toContain('<blockquote>');
  expect(signed.html).toContain('<p>Sam');
  expect(resolveBodyParts({ body: signed.text }, short)).toEqual(signed);
 });

 it('preserves quoted history and moves only the sender signature block', () => {
  const short = { text: 'Sam', html: '<p>Sam</p>' };
  const body = 'Reply\n\nSam\n\nMore details.\n\nOn Monday, Taylor wrote:\nEarlier message\n\nSam';
  const signed = resolveBodyParts({ body }, short);
  expect(signed.text).toBe('Reply\n\nMore details.\n\nSam\n\nOn Monday, Taylor wrote:\nEarlier message\n\nSam');
  expect(occurrences(signed.html ?? '', '<p>Sam</p>')).toBe(2);
  expect(resolveBodyParts({ body: signed.text }, short).text).toBe(signed.text);
 });

 it('does not sign twice when body already ends with the signature text', () => {
  const bodyWithSig = 'Hello world\n\n-- \nJane Doe\nAcme Corp';
  const resolved = resolveBodyParts({ body: bodyWithSig }, signature);

  expect(resolved.text).toBe(bodyWithSig);
 });

 it('recognises a stored copy whose line endings changed in transit', () => {
  // A body read back out of MIME arrives with CRLF and padded lines, so a byte
  // comparison against the stored signature would miss the copy it is meant to find.
  const fromMime = 'Hello world\r\n\r\n--   \r\nJane Doe  \r\nAcme Corp\r\n';
  const resolved = resolveBodyParts({ body: fromMime }, signature);

  expect(occurrences(resolved.text ?? '', 'Jane Doe')).toBe(1);
  expect((resolved.text ?? '').endsWith(signature.text)).toBe(true);
 });

 it('moves a signature that is no longer last back to the end rather than adding another', () => {
  // What an agent produces after editing what read_draft handed it: the
  // signature ends up mid-body with new prose beneath it.
  const edited = `Hello world\n\n${signature.text}\n\nAdded after the signature.`;
  const resolved = resolveBodyParts({ body: edited }, signature);

  expect(occurrences(resolved.text ?? '', 'Jane Doe')).toBe(1);
  expect(resolved.text).toBe(`Hello world\n\nAdded after the signature.\n\n${signature.text}`);
 });

 it('collapses a body that already carries two copies down to one', () => {
  const doubled = `Hello world\n\n${signature.text}\n\n${signature.text}`;
  const resolved = resolveBodyParts({ body: doubled }, signature);

  expect(occurrences(resolved.text ?? '', 'Jane Doe')).toBe(1);
 });

 it('renders the HTML part from the body with the signature taken out', () => {
  // Otherwise the plain-text signature in the body renders into the HTML part as
  // ordinary Markdown, where there is no signature block to recognise and the
  // real one gets appended underneath it.
  const bodyCarryingSig = `Hello world\n\n${signature.text}`;
  const resolved = resolveBodyParts({ body: bodyCarryingSig }, signature);

  expect(occurrences(resolved.html ?? '', 'Jane Doe')).toBe(1);
  expect(resolved.html).toContain(SIGNATURE_MARKER);
 });

 it('leaves body HTML alone when it already contains a gmail_signature block', () => {
  // That block is whatever Gmail's composer wrote or the user edited it into,
  // so replacing it with the account default would discard a deliberate change.
  const existingHtml = `<p>Hello</p><div class="${SIGNATURE_MARKER}" data-smartmail="${SIGNATURE_MARKER}">Old Signature</div>`;
  const resolved = resolveBodyParts(
   { body: 'Hello', htmlBody: existingHtml, mimeType: 'text/html' },
   signature,
  );

  expect(resolved.html).toBe(existingHtml);
  expect(resolved.html).not.toContain('<b>Jane Doe</b>');
 });

 it('replaces a raw inlined copy of the signature HTML with one wrapped block', () => {
  const rawSigHtml = `<p>Hello</p>\n${signature.html}`;
  const resolved = resolveBodyParts(
   { htmlBody: rawSigHtml, mimeType: 'text/html' },
   signature,
  );

  expect(occurrences(resolved.html ?? '', 'Jane Doe')).toBe(1);
  expect(resolved.html).toBe(`<p>Hello</p>\n<div><br></div>\n${wrapSignatureHtml(signature.html)}`);
 });

 it('still signs a reply whose quoted earlier message carries its own signature block', () => {
  const quoted =
   `<div class="gmail_quote"><blockquote class="gmail_quote"><p>Earlier</p>` +
   `<div dir="ltr" class="${SIGNATURE_MARKER}" data-smartmail="${SIGNATURE_MARKER}">Their Signature</div></blockquote></div>`;
  const resolved = resolveBodyParts({ htmlBody: `<p>Reply</p>${quoted}`, mimeType: 'text/html' }, signature);

  expect(resolved.html).toContain(quoted);
  expect(resolved.html?.endsWith(wrapSignatureHtml(signature.html))).toBe(true);
  expect(occurrences(resolved.html ?? '', 'Their Signature')).toBe(1);
 });

 it('does not strip a copy of the signature that sits inside a quoted message', () => {
  const quoted = `<blockquote>${wrapSignatureHtml(signature.html)}</blockquote>`;
  const resolved = resolveBodyParts({ htmlBody: `<p>Reply</p>${quoted}`, mimeType: 'text/html' }, signature);

  expect(occurrences(resolved.html ?? '', 'Jane Doe')).toBe(2);
  expect(resolved.html?.endsWith(wrapSignatureHtml(signature.html))).toBe(true);
 });

 it('writes the "-- " separator for a signature that does not carry its own', () => {
  const plain: SignatureParts = { text: 'Jane Doe', html: '<div>Jane Doe</div>' };
  const resolved = resolveBodyParts({ body: 'Hello', mimeType: 'text/html' }, plain);

  expect(resolved.html).toBe(
   `<p>Hello</p>\n<div><br></div>\n<span class="gmail_signature_prefix">-- </span><br>` +
   `<div dir="ltr" class="${SIGNATURE_MARKER}" data-smartmail="${SIGNATURE_MARKER}"><div>Jane Doe</div></div>`,
  );
 });

 it('is idempotent: re-resolving a signed HTML body adds nothing', () => {
  const plain: SignatureParts = { text: 'Jane Doe', html: '<div>Jane Doe</div>' };
  const once = resolveBodyParts({ body: 'Hello', mimeType: 'text/html' }, plain).html ?? '';
  const twice = resolveBodyParts({ htmlBody: once, mimeType: 'text/html' }, plain).html;

  expect(twice).toBe(once);
 });

 it('appends text signature and emits no HTML part when mimeType is text/plain', () => {
  const resolved = resolveBodyParts({ body: 'Hello', mimeType: 'text/plain' }, signature);

  expect(resolved.mimeType).toBe('text/plain');
  expect(resolved.text).toBe('Hello\n\n-- \nJane Doe\nAcme Corp');
  expect(resolved.html).toBeUndefined();

  const raw = createEmailMessage({ to: ['a@example.com'], subject: 'S', body: 'Hello', mimeType: 'text/plain' }, signature);
  expect(getHeader(raw, 'Content-Type')).toBe('text/plain; charset=UTF-8');
  expect(raw).not.toContain('text/html');
  expect(raw).not.toContain(SIGNATURE_MARKER);
  expect(raw).toContain('Hello\n\n-- \nJane Doe\nAcme Corp');
 });

 it('appends signature to hand-authored htmlBody when mimeType is text/html', () => {
  const handAuthoredHtml = '<h1>Custom Header</h1><p>Custom content</p>';
  const resolved = resolveBodyParts(
   { htmlBody: handAuthoredHtml, mimeType: 'text/html' },
   signature,
  );

  expect(resolved.mimeType).toBe('text/html');
  expect(resolved.text).toBeUndefined();
  expect(resolved.html).toBe(
   `${handAuthoredHtml}\n<div><br></div>\n${wrapSignatureHtml(signature.html)}`,
  );
 });

 it('yields both parts for an empty body with signature rather than collapsing to text/plain', () => {
  const resolved = resolveBodyParts({ body: '' }, signature);

  expect(resolved.mimeType).toBe('multipart/alternative');
  expect(resolved.text).toBe(signature.text);
  expect(resolved.html).toBe(wrapSignatureHtml(signature.html));

  const raw = createEmailMessage({ to: ['a@example.com'], subject: 'S', body: '' }, signature);
  expect(getHeader(raw, 'Content-Type')).toMatch(/^multipart\/alternative; boundary=/);
  expect(raw).toContain('Content-Type: text/plain; charset=UTF-8');
  expect(raw).toContain('Content-Type: text/html; charset=UTF-8');
 });

 it('changes nothing when signature parts are empty strings', () => {
  const emptySignature: SignatureParts = { text: '', html: '' };
  const baseArgs = { body: 'Hello world' };
  const resolved = resolveBodyParts(baseArgs, emptySignature);
  const unsigned = resolveBodyParts(baseArgs);

  expect(resolved).toEqual(unsigned);

  const rawEmpty = createEmailMessage({ to: ['a@example.com'], subject: 'S', body: 'Hello world' }, emptySignature);
  const rawUnsigned = createEmailMessage({ to: ['a@example.com'], subject: 'S', body: 'Hello world' });
  const stripBoundary = (s: string) => s.replace(/----=_NextPart_[a-z0-9]+/g, 'BOUNDARY');
  expect(stripBoundary(rawEmpty)).toBe(stripBoundary(rawUnsigned));
 });
});

