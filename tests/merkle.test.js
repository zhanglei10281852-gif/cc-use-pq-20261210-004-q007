import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { leafHash, merkleProof, merkleRoot, verifyProof } from '../src/wire/merkle.js';

function frame(sequence) {
  return Buffer.from(`CTR-frame-${sequence}`);
}

test('每个叶子的包含证明都能独立还原同一树根', () => {
  const leaves = Array.from({ length: 13 }, (_, index) => leafHash(frame(index + 1)));
  const root = merkleRoot(leaves);
  for (let index = 0; index < leaves.length; index++) {
    const proof = merkleProof(leaves, index);
    assert.equal(verifyProof(frame(index + 1), proof, root), true);
  }
});

test('篡改叶子、借用别的证明或替换根都会被拒绝', () => {
  const leaves = Array.from({ length: 7 }, (_, index) => leafHash(frame(index + 1)));
  const root = merkleRoot(leaves);
  const proof = merkleProof(leaves, 3);
  const forged = Buffer.from(frame(4));
  forged[0] ^= 0x01;
  assert.equal(verifyProof(forged, proof, root), false);
  const otherRoot = merkleRoot(Array.from({ length: 7 }, (_, index) =>
    leafHash(Buffer.from(`other-${index}`))));
  assert.equal(verifyProof(frame(4), proof, otherRoot), false);
  const foreignProof = merkleProof(leaves, 5);
  assert.equal(verifyProof(frame(4), foreignProof, root), false);
  assert.throws(() => merkleProof(leaves, 99), /叶子位置超出索引范围/);
  assert.throws(() => verifyProof(frame(1), [{ side: 'above', hash: 'a'.repeat(64) }], root),
    /包含证明方向无效/);
});

test('叶子与内部节点使用域分离，无法互相冒充', () => {
  const leaves = [leafHash(frame(1)), leafHash(frame(2))];
  const root = merkleRoot(leaves);
  const handcraftedNode = createHash('sha256').update(Buffer.from([0]))
    .update(leaves[0]).update(leaves[1]).digest();
  assert.notEqual(handcraftedNode.toString('hex'), root);
});

test('空轨迹仍有确定的根且不接受越界证明', () => {
  const root = merkleRoot([]);
  assert.match(root, /^[0-9a-f]{64}$/);
  assert.throws(() => merkleProof([], 0), /叶子位置超出索引范围/);
});
