import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  scryptSync
} from 'node:crypto';

/**
 * @description Encryption utility for securing data at rest.
 * Uses AES-256-GCM for authenticated encryption with associated data.
 *
 * New ciphertexts use the versioned format `v1:<salt>:<iv>:<authTag>:<ciphertext>`
 * with a random per-value salt and IV (all hex-encoded).
 * The legacy format `<iv>:<authTag>:<ciphertext>` (derived with a static salt)
 * can still be decrypted for backwards compatibility.
 */
export class Encryption {
  private readonly password: string;
  private legacyKey?: Buffer;
  private readonly algorithm = 'aes-256-gcm';
  private readonly keyLength = 32; // 256 bits

  constructor(password: string) {
    this.password = password;
  }

  /**
   * @description Encrypt a string value.
   * @param plaintext - The text to encrypt
   * @returns Encrypted data in format: v1:salt:iv:authTag:ciphertext (all hex-encoded)
   */
  encrypt(plaintext: string): string {
    const salt = randomBytes(16);
    const key = scryptSync(this.password, salt, this.keyLength);
    const iv = randomBytes(12); // GCM standard: 12 bytes
    const cipher = createCipheriv(this.algorithm, key, iv);

    const encrypted = Buffer.concat([
      cipher.update(plaintext, 'utf8'),
      cipher.final()
    ]);

    const authTag = cipher.getAuthTag();

    return `v1:${salt.toString('hex')}:${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
  }

  /**
   * @description Decrypt an encrypted string.
   * @param ciphertext - The encrypted data in v1 or legacy format
   * @returns Decrypted plaintext
   * @throws Error if decryption fails (invalid key, corrupted data, etc.)
   */
  decrypt(ciphertext: string): string {
    const parts = ciphertext.split(':');

    // Current format: v1:salt:iv:authTag:ciphertext
    if (parts.length === 5 && parts[0] === 'v1') {
      const [, saltHex, ivHex, authTagHex, encryptedHex] = parts;
      const salt = Buffer.from(saltHex, 'hex');
      const key = scryptSync(this.password, salt, this.keyLength);

      return this.decryptWithKey(key, ivHex, authTagHex, encryptedHex);
    }

    // Legacy format: iv:authTag:ciphertext (static salt)
    if (parts.length === 3) {
      const [ivHex, authTagHex, encryptedHex] = parts;

      if (!this.legacyKey)
        // Legacy key derivation, kept only to decrypt pre-v1 ciphertexts
        this.legacyKey = scryptSync(
          this.password,
          'mikroauth-salt',
          this.keyLength
        );

      return this.decryptWithKey(
        this.legacyKey,
        ivHex,
        authTagHex,
        encryptedHex
      );
    }

    throw new Error('Invalid encrypted data format');
  }

  /**
   * @description Decrypt with a specific key and validate the auth tag.
   */
  private decryptWithKey(
    key: Buffer,
    ivHex: string,
    authTagHex: string,
    encryptedHex: string
  ): string {
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const encrypted = Buffer.from(encryptedHex, 'hex');

    const decipher = createDecipheriv(this.algorithm, key, iv);
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
      decipher.update(encrypted),
      decipher.final()
    ]);

    return decrypted.toString('utf8');
  }
}
