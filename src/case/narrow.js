import { readFile } from 'node:fs/promises';
import { basename, dirname, resolve } from 'node:path';
import { ImageCatalog } from '../images/catalog.js';
import { AddressSpace } from '../replay/address-space.js';
import { ProtectionReview } from '../replay/protection.js';
import { documentHash } from './review.js';
import { boundedFile, digest, fields, identifier, jsonBytes, localFile } from './input.js';
import { FrameReader } from '../wire/frame.js';
import { leafHash, MerkleTree, verifyProof } from '../wire/merkle.js';
import { CountingReader } from '../wire/random-access.js';

// 每次回查（含首次与再次）从原始轨迹介质读取的硬上限。
export const NARROW_READ_BUDGET = 512 * 1024;
export const NARROW_PACKET_BYTES = 48 * 1024 * 1024;
const HEX64 = /^[0-9a-f]{64}$/;

function assertIndex(index, size) {
  if (!HEX64.test(index.merkleRoot) || !Array.isArray(index.frames) || !Array.isArray(index.gaps)) {
    throw new Error('登记帧索引结构无效');
  }
  let previousSequence = 0;
  let previousOffset = -1;
  for (const entry of index.frames) {
    if (!Number.isSafeInteger(entry.sequence) || entry.sequence <= previousSequence
        || !Number.isSafeInteger(entry.offset) || entry.offset < 0
        || !Number.isSafeInteger(entry.length) || entry.length <= 0
        || entry.offset < previousOffset || entry.offset + entry.length > size
        || !HEX64.test(entry.leaf)) {
      throw new Error('登记帧索引的帧位置或摘要无效');
    }
    if (entry.kind === 'map' && (!Number.isSafeInteger(entry.slot) || entry.slot < 1)) {
      throw new Error('登记帧索引缺少映射槽');
    }
    previousSequence = entry.sequence;
    previousOffset = entry.offset;
  }
  let lastGap = 0;
  for (const gap of index.gaps) {
    if (!Number.isSafeInteger(gap.first) || !Number.isSafeInteger(gap.last)
        || gap.first <= lastGap || gap.last < gap.first || gap.last > 0xffffffff) {
      throw new Error('登记帧索引的缺口区间无效');
    }
    lastGap = gap.last;
  }
}

const WIRE_CHANNEL = Object.freeze({ thermal: 1, power: 2, insulation: 3 });

// 选出重放指定停机所需的最小帧集合。
// 为与全程重放得到完全相同的结论，需要：停机及恢复之前的全部映射/卸载与缺口，
// 前窗内同通道采样（含缺口之前仍保留为证据的采样），以及目标停机和它的恢复。
export function selectFrames(index, incident) {
  const channel = WIRE_CHANNEL[incident.channel];
  if (!channel) {
    throw new Error('停机保护通道无效');
  }
  const windowStart = BigInt(incident.windowStart);
  const lastSequence = incident.recovery ? incident.recovery.sequence : incident.sequence;
  const selected = new Map();
  const keep = (entry) => {
    if (entry.sequence <= lastSequence) {
      selected.set(entry.sequence, entry);
    }
  };
  for (const entry of index.frames) {
    if (entry.sequence > lastSequence) {
      break;
    }
    if (entry.kind === 'map' || entry.kind === 'unmap') {
      keep(entry);
    } else if (entry.kind === 'sample') {
      const tick = BigInt(entry.tick);
      if (entry.channel === channel && tick >= windowStart && tick <= BigInt(incident.tick)) {
        keep(entry);
      }
    } else if (entry.kind === 'trip') {
      if (entry.sequence === incident.sequence) {
        keep(entry);
      }
    } else if (entry.kind === 'recovery' && incident.recovery) {
      if (entry.sequence === incident.recovery.sequence
          && entry.tripSequence === incident.sequence) {
        keep(entry);
      }
    }
  }
  if (!selected.has(incident.sequence)) {
    throw new Error('登记索引缺少指定停机的帧');
  }
  if (incident.recovery && !selected.has(incident.recovery.sequence)) {
    throw new Error('登记索引缺少指定停机的恢复帧');
  }
  return {
    entries: [...selected.values()].sort((a, b) => a.sequence - b.sequence),
    lastSequence,
  };
}

// 只重放目标停机收束之前的缺口；更靠后的缺口属于后续停机，不进入本次判断。
function relevantGaps(gaps, lastSequence) {
  return gaps.filter((gap) => gap.first <= lastSequence);
}

// 缺口事件与选中帧按序号归并；二者在原件中天然不相交。
function* mergeTimeline(frames, gaps) {
  let gapIndex = 0;
  for (const frame of frames) {
    while (gapIndex < gaps.length && gaps[gapIndex].last < frame.sequence) {
      yield { kind: 'gap', ...gaps[gapIndex] };
      gapIndex++;
    }
    yield frame;
  }
  while (gapIndex < gaps.length) {
    yield { kind: 'gap', ...gaps[gapIndex] };
    gapIndex++;
  }
}

function gapEvent(gap) {
  return {
    kind: 'gap',
    first: gap.first,
    last: gap.last,
    before: gap.before === null ? null : BigInt(gap.before),
    after: gap.after === null ? null : BigInt(gap.after),
  };
}

// 仅用窄包内容独立重放指定停机，不读取原始轨迹。
export function replayNarrowPacket(packet, expectedHash) {
  fields(packet, ['body', 'sha256'], '窄包');
  const { body, sha256 } = packet;
  if (sha256 !== documentHash(body)) {
    throw new Error('窄包内容摘要不符');
  }
  if (expectedHash !== undefined && expectedHash !== sha256) {
    throw new Error('窄包与接收方持有的摘要不匹配');
  }
  fields(body, ['schema', 'caseId', 'station', 'session', 'target', 'capture', 'policy',
    'images', 'gaps', 'frames'], '窄包内容');
  if (body.schema !== 1) {
    throw new Error('不支持的窄包协议版本');
  }
  identifier(body.caseId, '案件');
  if (!HEX64.test(body.capture.sha256) || !HEX64.test(body.capture.merkleRoot)) {
    throw new Error('窄包采集身份无效');
  }
  if (!Array.isArray(body.frames) || body.frames.length < 1 || body.frames.length > 400_000) {
    throw new Error('窄包证据帧数量无效');
  }
  for (const entry of body.frames) {
    fields(entry, ['sequence', 'raw', 'leaf', 'proof'], '窄包证据帧');
    const raw = Buffer.from(entry.raw, 'base64');
    if (!raw.length || raw.length > 64 * 1024) {
      throw new Error('窄包证据帧尺寸无效');
    }
    const leaf = leafHash(raw);
    if (leaf.toString('hex') !== entry.leaf) {
      throw new Error(`证据帧 ${entry.sequence} 的叶子摘要不符`);
    }
    // 每一帧都凭包含证明锚定登记原件的默克尔根，接收方无需接触原件。
    if (!verifyProof(raw, entry.proof, body.capture.merkleRoot)) {
      throw new Error(`证据帧 ${entry.sequence} 不属于登记原始轨迹`);
    }
  }
  const catalog = ImageCatalog.fromEmbedded(body.images);
  const addresses = new AddressSpace(catalog);
  const protection = new ProtectionReview(body.policy);
  const decoded = [];
  for (const entry of body.frames) {
    const reader = new FrameReader();
    const frames = [...reader.push(Buffer.from(entry.raw, 'base64'))];
    reader.finish();
    if (frames.length !== 1 || frames[0].sequence !== entry.sequence) {
      throw new Error(`证据帧 ${entry.sequence} 无法独立解码`);
    }
    decoded.push(frames[0]);
  }
  const lastSequence = decoded.at(-1).sequence;
  // 只重放目标停机收束之前的缺口；更靠后的缺口属于后续停机，不进入本次判断。
  const gapEvents = body.gaps
    .filter((gap) => gap.first <= lastSequence)
    .map(gapEvent);
  const timeline = [...mergeTimeline(decoded, gapEvents)];
  for (const event of timeline) {
    if (event.kind === 'gap') {
      addresses.cover(event);
      protection.gap(event);
    } else if (event.kind === 'sample') {
      protection.sample(event, addresses.attribute(event));
    } else {
      addresses.cover(event);
      protection.event(event);
    }
  }
  const { incidents, diagnostics } = protection.finish();
  if (incidents.length !== 1 || incidents[0].sequence !== body.target.sequence) {
    throw new Error('窄包重放未能独立还原指定停机');
  }
  const incident = incidents[0];
  const provenance = incident.evidence.map((point) => ({
    sequence: point.sequence,
    tick: point.tick,
    slot: point.slot,
    image: point.image,
    buildId: point.buildId,
    imageHash: point.imageHash,
    symbol: point.symbol,
    mapSequence: point.mapSequence,
    pc: point.pc,
    fileOffset: point.fileOffset,
    displacement: point.displacement,
  }));
  // 区分三种取证处境：合法延续的装载、丢失关键装载、缺口之外另有独立证据。
  // 以停机序号之前最近的缺口为界，看支撑证据所用映射是否都建立在缺口之后。
  let classification;
  const priorGap = [...gapEvents].reverse().find((gap) => gap.last < body.target.sequence);
  if (!priorGap) {
    // 停机之前没有任何缺口：活动映射自始连续，证据不足只可能来自采样或映像本身。
    classification = 'continuous-mapping';
  } else if (incident.evidence.length
      && incident.evidence.every((point) => point.mapSequence > priorGap.last)) {
    // 缺口之后重新建立了映射，并取得可独立核验的同通道函数证据。
    classification = 'independent-evidence-after-gap';
  } else {
    // 缺口可能抹掉了关键装载，且没有缺口之后的新映射证据兜底。
    classification = 'critical-mapping-missing';
  }
  return {
    caseId: body.caseId,
    station: body.station,
    packetSha256: sha256,
    captureSha256: body.capture.sha256,
    merkleRoot: body.capture.merkleRoot,
    targetSequence: body.target.sequence,
    framesVerified: body.frames.length,
    gapsReplayed: gapEvents.length,
    classification,
    readiness: incident.readiness,
    outcome: incident.outcome,
    reasons: incident.reasons,
    incident,
    provenance,
    diagnostics,
  };
}

// 从登记索引与原始轨迹抽取窄包；读取字节受同一预算硬性约束。
export async function buildNarrowPacket({ analysis, index, manifest, bundleDirectory,
  incidentSequence }) {
  if (!Number.isSafeInteger(incidentSequence) || incidentSequence < 1) {
    throw new Error('停机序号无效');
  }
  const incident = analysis.incidents.find((item) => item.sequence === incidentSequence);
  if (!incident) {
    throw new Error('指定序号没有停机事件');
  }
  if (index.bytes !== analysis.coverage.bytes) {
    throw new Error('帧索引字节数与采集覆盖记录不符');
  }
  if (index.merkleRoot !== analysis.merkleRoot) {
    throw new Error('帧索引默克尔根与案件登记断链');
  }
  assertIndex(index, index.bytes);
  const { entries, lastSequence } = selectFrames(index, incident);
  const captureDeclaration = manifest.capture;
  if (captureDeclaration.sha256 !== analysis.coverage.sha256) {
    throw new Error('采集声明摘要与案件登记不符');
  }
  const directory = resolve(bundleDirectory);
  const capturePath = await localFile(directory, captureDeclaration.file, analysis.coverage.bytes);
  const reader = await CountingReader.open(capturePath, index.bytes, NARROW_READ_BUDGET);
  const tree = new MerkleTree(index.frames.map((item) => Buffer.from(item.leaf, 'hex')));
  if (tree.root !== index.merkleRoot) {
    throw new Error('帧索引叶子无法重建登记默克尔根');
  }
  const positionBySequence = new Map(index.frames.map((item, position) => [item.sequence, position]));
  const packetFrames = [];
  try {
    for (const entry of entries) {
      const raw = await reader.read(entry.offset, entry.length);
      const leaf = leafHash(raw);
      if (leaf.toString('hex') !== entry.leaf) {
        throw new Error(`帧 ${entry.sequence} 的叶子与登记索引不符`);
      }
      packetFrames.push({
        sequence: entry.sequence,
        raw: raw.toString('base64'),
        leaf: entry.leaf,
        proof: tree.proof(positionBySequence.get(entry.sequence)),
      });
    }
  } finally {
    await reader.close();
  }
  const readBytes = reader.readBytes;
  const neededSlots = new Set(entries.filter((entry) => entry.kind === 'map').map((entry) => entry.slot));
  const images = [];
  for (const declaration of manifest.images) {
    if (!neededSlots.has(declaration.slot)) {
      continue;
    }
    const imagePath = await localFile(directory, declaration.file, 16 * 1024 * 1024);
    const data = await readFile(imagePath);
    if (digest(data) !== declaration.sha256) {
      throw new Error(`映像槽 ${declaration.slot} 摘要与采集声明不符`);
    }
    images.push({
      slot: declaration.slot,
      name: declaration.name,
      buildId: declaration.buildId,
      sha256: declaration.sha256,
      data: data.toString('base64'),
    });
  }
  const body = {
    schema: 1,
    caseId: analysis.caseId,
    station: analysis.station,
    session: analysis.session,
    target: { sequence: incident.sequence, channel: incident.channel },
    capture: {
      file: captureDeclaration.file,
      sha256: analysis.coverage.sha256,
      merkleRoot: analysis.merkleRoot,
    },
    policy: analysis.policy,
    images,
    gaps: relevantGaps(index.gaps, lastSequence),
    frames: packetFrames,
  };
  const packet = { body, sha256: documentHash(body) };
  // 自抽取即自验：保证窄包在离开站内时已经可独立重放且结论一致。
  const replayed = replayNarrowPacket(packet);
  if (documentHash(replayed.incident) !== documentHash(incident)) {
    throw new Error('窄包重放结论与登记分析不符');
  }
  return {
    packet,
    readBytes,
    budgetBytes: NARROW_READ_BUDGET,
    frameCount: packetFrames.length,
    imageCount: images.length,
  };
}

export async function readNarrowPacketFile(path) {
  const absolute = resolve(path);
  const bytes = await boundedFile(dirname(absolute), basename(absolute), NARROW_PACKET_BYTES);
  return jsonBytes(bytes, '窄包');
}

export async function replayNarrowPacketFile(path, expectedHash) {
  return replayNarrowPacket(await readNarrowPacketFile(path), expectedHash);
}

// 持有案件库时，可额外把窄包重放结论与站内登记分析逐字段核对。
export function crossCheckReplay(result, analysis) {
  const incident = analysis.incidents.find((item) => item.sequence === result.targetSequence);
  if (!incident) {
    throw new Error('案件登记中找不到窄包指定停机');
  }
  if (result.captureSha256 !== analysis.coverage.sha256
      || result.merkleRoot !== analysis.merkleRoot) {
    throw new Error('窄包采集身份与案件登记断链');
  }
  if (documentHash(result.incident) !== documentHash(incident)) {
    throw new Error('窄包重放的停机判断与案件登记不符');
  }
  return {
    caseId: result.caseId,
    targetSequence: result.targetSequence,
    classification: result.classification,
    agreesWithRegistration: true,
    registeredReadiness: incident.readiness,
    registeredReasons: incident.reasons,
  };
}
