import { createHash } from 'node:crypto';

// 域分离前缀，避免叶子与内部节点哈希互相伪造。
const LEAF_PREFIX = Buffer.from([0]);
const NODE_PREFIX = Buffer.from([1]);

export function leafHash(frame) {
  return createHash('sha256').update(LEAF_PREFIX).update(frame).digest();
}

function nodeHash(left, right) {
  return createHash('sha256').update(NODE_PREFIX).update(left).update(right).digest();
}

const EMPTY_ROOT = createHash('sha256').update(LEAF_PREFIX).digest('hex');

// 一次建树、多次取证明：层级预先算好，单条包含证明为 O(log n)。
export class MerkleTree {
  #levels;
  #count;

  constructor(leaves) {
    this.#count = leaves.length;
    if (!leaves.length) {
      this.#levels = [[]];
      return;
    }
    const levels = [leaves.map((leaf) => Buffer.from(leaf))];
    while (levels.at(-1).length > 1) {
      const current = levels.at(-1);
      const next = [];
      for (let cursor = 0; cursor < current.length; cursor += 2) {
        const left = current[cursor];
        const right = current[cursor + 1] ?? left;
        next.push(nodeHash(left, right));
      }
      levels.push(next);
    }
    this.#levels = levels;
  }

  get root() {
    return this.#count ? this.#levels.at(-1)[0].toString('hex') : EMPTY_ROOT;
  }

  get size() {
    return this.#count;
  }

  proof(index) {
    if (!Number.isSafeInteger(index) || index < 0 || index >= this.#count) {
      throw new Error('包含证明的叶子位置超出索引范围');
    }
    const proof = [];
    let position = index;
    for (let level = 0; level < this.#levels.length - 1; level++) {
      const current = this.#levels[level];
      const siblingAtRight = position % 2 === 0;
      const siblingPosition = siblingAtRight ? position + 1 : position - 1;
      const sibling = current[siblingPosition] ?? current[position];
      proof.push({
        side: siblingAtRight ? 'right' : 'left',
        hash: sibling.toString('hex'),
      });
      position >>>= 1;
    }
    return proof;
  }
}

// 完整原件只在建索引（接案）时顺序读取一次，此处由全部叶子求树根。
export function merkleRoot(leaves) {
  return new MerkleTree(leaves).root;
}

// 为指定叶子位置生成包含证明：每项给出兄弟摘要及其在当前层的左右位置。
export function merkleProof(leaves, index) {
  return new MerkleTree(leaves).proof(index);
}

function digestFromHex(value, context) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value)) {
    throw new Error(`${context}必须为 64 位十六进制摘要`);
  }
  return Buffer.from(value, 'hex');
}

// 接收方仅凭窄包中的叶子、证明与根即可核验，不接触原始轨迹。
export function verifyProof(leaf, proof, root) {
  if (!Array.isArray(proof) || proof.length > 32) {
    throw new Error('包含证明结构无效');
  }
  let node = leafHash(leaf);
  for (const item of proof) {
    if (!item || typeof item !== 'object' || !['left', 'right'].includes(item.side)) {
      throw new Error('包含证明方向无效');
    }
    const sibling = digestFromHex(item.hash, '包含证明兄弟摘要');
    node = item.side === 'right' ? nodeHash(node, sibling) : nodeHash(sibling, node);
  }
  return node.toString('hex') === root;
}
