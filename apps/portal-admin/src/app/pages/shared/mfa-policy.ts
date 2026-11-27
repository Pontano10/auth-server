import { MfaFactorId } from '../../services/admin-api.service';

/** How each method is shown to an administrator: name, what it is, and what ASVS says of it. */
export const MFA_METHOD_INFO: Record<MfaFactorId, { name: string; help: string; asvs: string }> = {
  WEBAUTHN_KEY: {
    name: 'Llave de seguridad (FIDO2/U2F)',
    help: 'Una llave física USB, NFC o Bluetooth.',
    asvs: 'Resistente al phishing y ligada a hardware: vale para el nivel 3 (6.3.3).',
  },
  WEBAUTHN_PLATFORM: {
    name: 'Biometría o passkey del dispositivo',
    help: 'Huella, cara o PIN del propio móvil u ordenador.',
    asvs: 'Resistente al phishing: vale para el nivel 3 (6.3.3).',
  },
  TOTP: {
    name: 'App autenticadora (TOTP)',
    help: 'Un código de 6 dígitos que cambia cada 30 segundos.',
    asvs: 'Vale hasta el nivel 2; el nivel 3 pide un factor resistente al phishing.',
  },
  PUSH: {
    name: 'Notificación push',
    help: 'Aprobar el acceso desde una app móvil.',
    asvs: 'Necesita un proveedor y límite de avisos (6.6.4). Aún no disponible.',
  },
  COORDINATE_CARD: {
    name: 'Tarjeta de coordenadas',
    help: 'Un valor de una tarjeta impresa con casillas.',
    asvs: 'Secreto de búsqueda (6.5.1): nivel bajo.',
  },
  EMAIL_CODE: {
    name: 'Código por correo',
    help: 'Un código de 6 dígitos enviado al correo verificado.',
    asvs: 'Nivel bajo: no vale para el nivel 3 (6.3.6).',
  },
  SMS_CODE: {
    name: 'Código por SMS',
    help: 'Un código enviado al móvil.',
    asvs: 'Necesita un proveedor; no vale para el nivel 3 (6.6.1). Aún no disponible.',
  },
};

export const MFA_LEVEL_LABEL: Record<number, string> = { 1: 'Bajo', 2: 'Medio', 3: 'Alto' };

/** Where a resolved value comes from, in words. */
export function mfaSourceLabel(source: string | undefined, here: string): string {
  switch (source) {
    case here:
      return 'Definido aquí';
    case 'GLOBAL':
      return 'Heredado de Global';
    case 'APP':
      return 'Heredado de Aplicación';
    case 'CLIENT':
      return 'Definido en el cliente';
    case 'GUARDRAIL':
      return 'Obligatorio en todo (global)';
    case 'UNAVAILABLE':
      return 'Requiere proveedor';
    default:
      return 'Valor por defecto';
  }
}
