import type { PikoDB } from 'pikodb';

import type { StorageProvider } from '../interfaces/index.js';
import { Encryption } from '../utils/encryption.js';

/**
 * @description PikoDB implementation of the StorageProvider interface.
 * Provides lightweight, reliable key-value storage with optional encryption.
 */
export class PikoDBProvider implements StorageProvider {
  private readonly db: PikoDB;
  private readonly encryption?: Encryption;
  private readonly PREFIX_KV = 'kv:';
  private readonly PREFIX_COLLECTION = 'coll:';
  private readonly TABLE_NAME = 'mikroauth';

  constructor(pikoDB: PikoDB, encryptionKey?: string) {
    this.db = pikoDB;
    if (encryptionKey) {
      this.encryption = new Encryption(encryptionKey);
    }
  }

  /**
   * @description Start the PikoDB instance.
   */
  public async start() {
    await this.db.start();
  }

  /**
   * @description Close the database connection and clean up resources.
   */
  public async close(): Promise<void> {
    await this.db.close();
  }

  /**
   * @description Set a value with optional expiry.
   */
  async set(key: string, value: string, expirySeconds?: number): Promise<void> {
    const dbKey = `${this.PREFIX_KV}${key}`;
    const storedValue = this.encryption
      ? this.encryption.encrypt(value)
      : value;
    const expiration = expirySeconds
      ? Date.now() + expirySeconds * 1000
      : undefined;

    await this.db.write(this.TABLE_NAME, dbKey, storedValue, expiration);
  }

  /**
   * @description Get a value by key.
   */
  async get(key: string): Promise<string | null> {
    const dbKey = `${this.PREFIX_KV}${key}`;

    const result = await this.db.get(this.TABLE_NAME, dbKey);

    if (!result) return null;

    return this.encryption ? this.encryption.decrypt(result) : result;
  }

  /**
   * @description Delete a key (and any matching collection).
   */
  async delete(key: string): Promise<void> {
    await this.db.delete(this.TABLE_NAME, `${this.PREFIX_KV}${key}`);
    await this.db.delete(this.TABLE_NAME, `${this.PREFIX_COLLECTION}${key}`);
  }

  /**
   * @description Read a collection together with its expiration timestamp.
   */
  private async readCollection(
    collectionKey: string
  ): Promise<{ items: string[]; expiration: number | null } | null> {
    const dbKey = `${this.PREFIX_COLLECTION}${collectionKey}`;
    const record = await this.db.getRecord<string>(this.TABLE_NAME, dbKey);

    if (!record) return null;

    const decrypted = this.encryption
      ? this.encryption.decrypt(record.value)
      : record.value;

    return {
      items: JSON.parse(decrypted),
      expiration: record.expiration ?? null
    };
  }

  /**
   * @description Write a collection, preserving the given expiration timestamp.
   */
  private async writeCollection(
    collectionKey: string,
    items: string[],
    expiration: number | null
  ): Promise<void> {
    const dbKey = `${this.PREFIX_COLLECTION}${collectionKey}`;
    const serialized = JSON.stringify(items);
    const storedValue = this.encryption
      ? this.encryption.encrypt(serialized)
      : serialized;

    await this.db.write(
      this.TABLE_NAME,
      dbKey,
      storedValue,
      expiration ?? undefined
    );
  }

  /**
   * @description Add an item to a collection.
   */
  async addToCollection(
    collectionKey: string,
    item: string,
    expirySeconds?: number
  ): Promise<void> {
    const existing = await this.readCollection(collectionKey);
    const collection = existing?.items ?? [];

    if (!collection.includes(item)) collection.push(item);

    const expiration = expirySeconds
      ? Date.now() + expirySeconds * 1000
      : (existing?.expiration ?? null);

    await this.writeCollection(collectionKey, collection, expiration);
  }

  /**
   * @description Remove an item from a collection.
   */
  async removeFromCollection(
    collectionKey: string,
    item: string
  ): Promise<void> {
    const existing = await this.readCollection(collectionKey);
    if (!existing) return;

    const collection = existing.items.filter((i: string) => i !== item);

    await this.writeCollection(collectionKey, collection, existing.expiration);
  }

  /**
   * @description Get all items in a collection.
   */
  async getCollection(collectionKey: string): Promise<string[]> {
    const existing = await this.readCollection(collectionKey);
    return existing ? existing.items : [];
  }

  /**
   * @description Get the number of items in a collection.
   */
  async getCollectionSize(collectionKey: string): Promise<number> {
    const items = await this.getCollection(collectionKey);
    return items.length;
  }

  /**
   * @description Remove and return the oldest item from a collection.
   */
  async removeOldestFromCollection(
    collectionKey: string
  ): Promise<string | null> {
    const existing = await this.readCollection(collectionKey);
    if (!existing) return null;

    const collection = existing.items;
    if (collection.length === 0) return null;

    // Remove the oldest item (first in the array)
    const oldest = collection.shift() ?? null;

    await this.writeCollection(collectionKey, collection, existing.expiration);

    return oldest;
  }

  /**
   * @description Find keys matching a pattern.
   * Supports wildcards: * (any characters) and ? (single character).
   */
  async findKeys(pattern: string): Promise<string[]> {
    // Convert wildcard pattern to regex pattern (escape regex specials first)
    const regexPattern = pattern
      .replace(/[.+^${}()|[\]\\]/g, '\\$&') // Escape regex specials
      .replace(/\*/g, '.*') // Convert * to .*
      .replace(/\?/g, '.'); // Convert ? to .

    const regex = new RegExp(`^${regexPattern}$`);

    // Get all keys from the table (avoids reading and cloning every value)
    const allKeys = await this.db.keys(this.TABLE_NAME);

    // Filter and transform keys
    return allKeys
      .filter(
        (key) => typeof key === 'string' && key.startsWith(this.PREFIX_KV)
      )
      .map((key) => key.substring(this.PREFIX_KV.length)) // Extract key part after prefix
      .filter((key) => regex.test(key)); // Apply the regex pattern
  }
}
