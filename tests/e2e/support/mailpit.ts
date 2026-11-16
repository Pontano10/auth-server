import { readFile } from 'node:fs/promises';

interface MailAddress {
  Address?: string;
}

interface MailSummary {
  ID: string;
  Created?: string;
  Subject?: string;
  To?: MailAddress[];
}

export interface CapturedEmail {
  Subject?: string;
  Text?: string;
  HTML?: string;
}

const apiOrigin = process.env['AUTH_MONO_MAILPIT_API_ORIGIN'];
const credentialsPath = process.env['AUTH_MONO_MAILPIT_AUTH_FILE'];

async function authorizationHeader(): Promise<string> {
  if (!apiOrigin || !credentialsPath)
    throw new Error('Falta la configuración del buzón SMTP de pruebas.');
  const file = await readFile(credentialsPath, 'utf8');
  const match = file.match(/^([^:\r\n]+):([^\r\n]+)$/m);
  if (!match) throw new Error('El archivo de acceso al buzón SMTP no tiene el formato esperado.');
  return `Basic ${Buffer.from(`${match[1]}:${match[2]}`).toString('base64')}`;
}

async function searchMessage(
  recipient: string,
  subject: string,
  startedAt: number,
  authorization: string,
): Promise<MailSummary | null> {
  const query = new URLSearchParams({
    query: `to:"${recipient}" subject:"${subject}"`,
    limit: '50',
  });
  const response = await fetch(`${apiOrigin}/api/v1/search?${query}`, {
    headers: { Authorization: authorization },
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error(`La API del buzón SMTP respondió HTTP ${response.status}.`);
  const data = (await response.json()) as { messages?: MailSummary[] };
  const cutoff = startedAt - 1000;
  return (
    (data.messages ?? []).find((message) => {
      const addresses = (message.To ?? []).map((address) => address.Address?.toLowerCase());
      const receivedAt = Date.parse(message.Created ?? '');
      return (
        addresses.includes(recipient.toLowerCase()) &&
        Number.isFinite(receivedAt) &&
        receivedAt >= cutoff
      );
    }) ?? null
  );
}

export async function receiveEmail(
  recipient: string,
  subject: string,
  startedAt: number,
): Promise<CapturedEmail> {
  const authorization = await authorizationHeader();
  const deadline = Date.now() + 45_000;
  let summary: MailSummary | null = null;
  let lastError = 'no hay un mensaje coincidente';
  while (Date.now() < deadline) {
    try {
      summary = await searchMessage(recipient, subject, startedAt, authorization);
      if (summary) break;
      lastError = 'no hay un mensaje coincidente';
    } catch (error) {
      lastError = error instanceof Error ? error.message : 'error desconocido de consulta';
      if (/HTTP (401|403)\b/.test(lastError)) {
        throw new Error(`No se pudo autenticar contra el buzón SMTP: ${lastError}`);
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  if (!summary) throw new Error(`No se recibió el correo esperado en Mailpit (${lastError}).`);
  const response = await fetch(`${apiOrigin}/api/v1/message/${encodeURIComponent(summary.ID)}`, {
    headers: { Authorization: authorization },
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error(`No se pudo leer el mensaje SMTP: HTTP ${response.status}.`);
  return (await response.json()) as CapturedEmail;
}

export function extractRecoveryCredential(email: CapturedEmail): string {
  const body = `${email.HTML ?? ''}\n${email.Text ?? ''}`;
  const credential = body.match(
    /[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43}/i,
  )?.[0];
  if (!credential)
    throw new Error(
      'El correo de recuperación no contiene una credencial con el formato esperado.',
    );
  return credential;
}

export function extractRecoveryLink(email: CapturedEmail): string {
  const link = email.Text?.match(/^Recuperar contraseña: (\S+)$/m)?.[1];
  if (!link) throw new Error('El correo de recuperación no contiene el enlace esperado.');
  return link;
}

/** The single-use link of an invitation: the secret travels in the fragment. */
export function extractInvitationLink(email: CapturedEmail): string {
  const link = `${email.Text ?? ''}\n${email.HTML ?? ''}`.match(
    /https?:\/\/[^\s"<>]+\/invitation\.html#[0-9a-f-]{36}\.[A-Za-z0-9_-]{43}/,
  )?.[0];
  if (!link) throw new Error('El correo de invitación no contiene el enlace esperado.');
  return link;
}

/** Code from the plain-text part, which must carry the same sentence as the HTML part. */
function extractCode(email: CapturedEmail, digits: number): string {
  const sentence = new RegExp(`Tu código de verificación es: (\\d{${digits}})(?!\\d)`);
  const fromText = email.Text?.match(sentence)?.[1];
  const fromHtml = email.HTML?.replace(/<[^>]+>/g, '').match(sentence)?.[1];
  if (!fromText || fromText !== fromHtml)
    throw new Error(`El correo no contiene el mismo código de ${digits} dígitos en HTML y texto.`);
  return fromText;
}

export function extractVerificationCode(email: CapturedEmail): string {
  return extractCode(email, 8);
}

export function extractMfaCode(email: CapturedEmail): string {
  return extractCode(email, 6);
}
