import { createHash } from 'node:crypto';
import { constants, createReadStream } from 'node:fs';
import { FrameReader } from './frame.js';
import { leafHash, merkleRoot } from './merkle.js';

export const MAX_CAPTURE_BYTES = 64 * 1024 * 1024;
export const MAX_FRAMES = 400_000;

class Coverage {
  #previous;
  #expected;
  #count = 0;
  #duplicates = 0;
  #missing = 0;
  #intervals = 0;
  #declaration;
  #pid;

  constructor(declaration, pid) {
    this.#declaration = declaration;
    this.#expected = declaration.first;
    this.#pid = pid;
  }

  #gap(last, nextTick) {
    const first = this.#expected;
    this.#missing += last - first + 1;
    this.#intervals++;
    return {
      kind: 'gap',
      first,
      last,
      before: this.#previous?.tick ?? null,
      after: nextTick,
    };
  }

  *record(frame) {
    const { sequence, tick, pid } = frame;
    if (pid !== this.#pid) {
      throw new Error(`事件 ${sequence} 的进程号与采集声明不符`);
    }
    if (sequence === this.#previous?.sequence) {
      if (!frame.raw.equals(this.#previous.raw)) {
        throw new Error(`事件 ${sequence} 的重传内容冲突`);
      }
      this.#duplicates++;
      return;
    }
    if (sequence < this.#expected || sequence > this.#declaration.last) {
      throw new Error(`事件 ${sequence} 超出采集声明或顺序倒退`);
    }
    if (this.#previous && tick < this.#previous.tick) {
      throw new Error(`采集时钟回退，事件 ${sequence}`);
    }
    if (sequence > this.#expected) {
      yield this.#gap(sequence - 1, tick);
    }
    this.#expected = sequence + 1;
    this.#previous = frame;
    this.#count++;
    const { raw, ...event } = frame;
    yield event;
  }

  end() {
    return this.#expected <= this.#declaration.last
      ? this.#gap(this.#declaration.last, null)
      : null;
  }

  summary() {
    return {
      first: this.#declaration.first,
      last: this.#declaration.last,
      events: this.#count,
      retransmissions: this.#duplicates,
      missing: this.#missing,
      intervals: this.#intervals,
    };
  }
}

export async function readCapture(path, declaration, pid, onEvent, options = {}) {
  const hash = createHash('sha256');
  const reader = new FrameReader();
  const coverage = new Coverage(declaration, pid);
  const leaves = [];
  const frames = [];
  const gaps = [];
  let bytes = 0;
  let framesSeen = 0;
  const stream = createReadStream(path, {
    highWaterMark: 32 * 1024,
    flags: constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0),
  });
  for await (const chunk of stream) {
    bytes += chunk.length;
    if (bytes > MAX_CAPTURE_BYTES) {
      throw new Error('采集文件超过单案字节上限');
    }
    hash.update(chunk);
    for (const frame of reader.push(chunk)) {
      if (++framesSeen > MAX_FRAMES) {
        throw new Error('采集帧数超出单案上限');
      }
      for (const event of coverage.record(frame)) {
        if (event.kind === 'gap') {
          gaps.push(event);
        }
        onEvent(event);
      }
      // 重传帧不进入叶子集合：覆盖核对只处理一次，索引与证明同样只认唯一序号。
      if (frame.sequence !== frames.at(-1)?.sequence) {
        const digest = leafHash(frame.raw);
        leaves.push(digest);
        frames.push({
          sequence: frame.sequence,
          offset: frame.position,
          length: frame.raw.length,
          tick: frame.tick.toString(),
          kind: frame.kind,
          ...(frame.kind === 'map' ? { slot: frame.slot } : {}),
          ...(frame.kind === 'unmap' ? { start: frame.start.toString() } : {}),
          ...(frame.kind === 'sample' ? { channel: frame.channel } : {}),
          ...(frame.kind === 'trip' ? { code: frame.code } : {}),
          ...(frame.kind === 'recovery' ? { tripSequence: frame.tripSequence } : {}),
          leaf: digest.toString('hex'),
        });
        options.onIndexedFrame?.(frames.at(-1));
      }
    }
  }
  reader.finish();
  const sha256 = hash.digest('hex');
  if (sha256 !== declaration.sha256) {
    throw new Error('采集文件摘要与声明不符');
  }
  const tail = coverage.end();
  if (tail) {
    gaps.push(tail);
    onEvent(tail);
  }
  options.onIndex?.({
    merkleRoot: merkleRoot(leaves),
    bytes,
    frames,
    gaps: gaps.map(({ first, last, before, after }) => ({
      first,
      last,
      before: before === null || before === undefined ? null : before.toString?.() ?? before,
      after: after === null || after === undefined ? null : after.toString?.() ?? after,
    })),
  });
  return { sha256, bytes, ...coverage.summary() };
}
