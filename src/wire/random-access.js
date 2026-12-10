import { constants } from 'node:fs';
import { open, stat } from 'node:fs/promises';

// 只读定位读取：每次回查从原始轨迹介质读取的字节都计入同一预算，
// 绝不顺序扫描整份轨迹，重复回查之间也不共享已读缓存。
export class CountingReader {
  #handle;
  #size;
  #readBytes = 0;
  #budget;

  constructor(handle, size, budget) {
    this.#handle = handle;
    this.#size = size;
    this.#budget = budget;
  }

  static async open(path, expectedSize, budget) {
    const info = await stat(path);
    if (!info.isFile()) {
      throw new Error('原始轨迹必须为普通文件');
    }
    if (info.size !== expectedSize) {
      throw new Error('原始轨迹字节数与登记索引不符，拒绝回查');
    }
    const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    return new CountingReader(handle, info.size, budget);
  }

  get readBytes() {
    return this.#readBytes;
  }

  get size() {
    return this.#size;
  }

  async read(offset, length) {
    if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length)
        || offset < 0 || length <= 0 || offset + length > this.#size) {
      throw new Error('定位读取范围超出原始轨迹');
    }
    this.#readBytes += length;
    if (this.#readBytes > this.#budget) {
      throw new Error(`本次回查读取 ${this.#readBytes} 字节，超出窄包预算 ${this.#budget} 字节`);
    }
    const buffer = Buffer.alloc(length);
    const result = await this.#handle.read(buffer, 0, length, offset);
    if (result.bytesRead !== length) {
      throw new Error('原始轨迹定位读取被截短');
    }
    return buffer;
  }

  async close() {
    await this.#handle.close();
  }
}
