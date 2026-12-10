import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildController, nativeEvents, writeBundle } from '../fixtures/bundle.js';
import { analyzeBundleWithIndex } from '../src/case/analysis.js';
import { readManifest } from '../src/case/input.js';
import { buildNarrowPacket, replayNarrowPacket, replayNarrowPacketFile,
  selectFrames } from '../src/case/narrow.js';
import { CountingReader } from '../src/wire/random-access.js';
import { encodeFrame } from '../src/wire/frame.js';
import { leafHash } from '../src/wire/merkle.js';
import { documentHash } from '../src/case/review.js';
import { digest } from '../src/case/input.js';

const LARGE_TARGET = 12 * 1024 * 1024;
const BUDGET = 512 * 1024;
let directory;
let controller;
let thermalPc;
let mapEvent;

before(async () => {
  directory = await mkdtemp(join(tmpdir(), 'charge-narrow-tests-'));
  controller = await buildController(join(directory, 'fixture'));
  const native = nativeEvents(controller.executable);
  mapEvent = native.find((event) => event.kind === 'map');
  thermalPc = native.find((event) => event.kind === 'sample' && event.channel === 1).pc;
});
after(async () => {
  await rm(directory, { recursive: true, force: true });
});

const sample = (sequence, tick, pc, channel) => ({ kind: 'sample', sequence, tick: BigInt(tick), pid: 1, pc, channel });
const trip = (sequence, tick, code) => ({ kind: 'trip', sequence, tick: BigInt(tick), pid: 1, code });
const recovery = (sequence, tick, tripSequence) => ({ kind: 'recovery', sequence, tick: BigInt(tick), pid: 1, tripSequence });
const map = (sequence, tick) => ({ ...mapEvent, sequence, tick: BigInt(tick), pid: 1 });

// 构造场景轨迹；large=true 时追加绝缘通道填充帧，使原件达到至少 12 MiB，
// 填充帧位于目标停机之后且属于别的通道，不影响被回查停机的判断。
async function writeScenarioBundle(name, events, { large = true, ...overrides } = {}) {
  const base = await mkdtemp(join(directory, name + '-'));
  const bundle = join(base, 'bundle');
  if (large) {
    const frameBytes = Buffer.concat(events.map(encodeFrame));
    if (frameBytes.length < LARGE_TARGET) {
      const padFrame = encodeFrame(sample(1, 0, 0xdeadbeefn, 3));
      const padCount = Math.ceil((LARGE_TARGET - frameBytes.length) / padFrame.length);
      const nextSequence = Math.max(...events.map((event) => event.sequence)) + 1;
      const lastTick = Math.max(...events.map((event) => Number(event.tick)));
      const padding = Array.from({ length: padCount }, (_, index) => ({
        kind: 'sample',
        sequence: nextSequence + index,
        tick: BigInt(lastTick + 1 + index),
        pid: 1,
        pc: 0xdeadbeefn,
        channel: 3,
      }));
      events = [...events, ...padding];
    }
  }
  const manifest = await writeBundle(bundle, controller, events, {
    caseId: name,
    last: events.at(-1).sequence,
    ...overrides,
  });
  return { base, bundle, manifest, events };
}

async function prepare(name, events, options) {
  const { large = true, ...overrides } = options ?? {};
  const { base, bundle, manifest, events: all } =
    await writeScenarioBundle(name, events, { large, ...overrides });
  const { analysis, index } = await analyzeBundleWithIndex(bundle);
  if (large) {
    assert.ok((await readFile(join(bundle, 'capture.bin'))).length >= LARGE_TARGET);
  }
  return { base, bundle, manifest, analysis, index, events: all };
}

// 目标热停机：装载在很靠前的序号，采样与停机在轨迹末尾之前。
function thermalScenario() {
  const events = [
    map(1, 1),
    sample(2, 40, thermalPc, 1),
    sample(3, 45, thermalPc, 1),
    trip(4, 50, 1),
    recovery(5, 55, 4),
  ];
  return { events, sequence: 4 };
}

test('至少 12 MiB 轨迹的首次和再次回查各自读取都不超过 512 KiB，且结论一致', async () => {
  const { events, sequence } = thermalScenario();
  const work = await prepare('narrow-large', events);
  const incident = work.analysis.incidents.find((item) => item.sequence === sequence);
  const selected = selectFrames(work.index, incident);
  assert.ok(selected.entries.length <= 8);
  const measured = [];
  for (const round of [1, 2]) {
    // 每轮独立打开原件，模拟服务车两次互不共享缓存的回查。
    const built = await buildNarrowPacket({
      analysis: work.analysis,
      index: work.index,
      manifest: work.manifest,
      bundleDirectory: work.bundle,
      incidentSequence: sequence,
    });
    measured.push(built.readBytes);
    assert.ok(built.readBytes <= BUDGET, `第 ${round} 次回读取超预算`);
    const result = replayNarrowPacket(built.packet);
    assert.equal(result.classification, 'continuous-mapping');
    assert.equal(result.readiness, 'eligible');
    assert.deepEqual(result.reasons, []);
    assert.equal(documentHash(result.incident), documentHash(incident));
    assert.equal(result.framesVerified, 5);
  }
  assert.deepEqual(measured[0], measured[1]);
  assert.ok(measured[0] < 4096, '只读取目标帧而非附近大段片段');
});

test('窄包脱离原始轨迹与案件库仍可独立重放，并核验属于原包', async () => {
  const { events, sequence } = thermalScenario();
  const work = await prepare('narrow-standalone', events, { large: false });
  const built = await buildNarrowPacket({
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: sequence,
  });
  const packetPath = join(work.base, 'narrow.json');
  await writeFile(packetPath, JSON.stringify(built.packet));
  const result = await replayNarrowPacketFile(packetPath, built.packet.sha256);
  assert.equal(result.captureSha256, work.analysis.coverage.sha256);
  assert.equal(result.merkleRoot, work.analysis.merkleRoot);
  assert.deepEqual(result.provenance.map(({ symbol }) => symbol), ['thermal_guard', 'thermal_guard']);
  assert.equal(result.incident.recovery.durationTicks, '5');
});

test('缺口之后重新建立映射并取得同通道证据，判为独立证据延续', async () => {
  // 序号 1、2 落入缺口，缺口在取证前窗内结束，随后重建映射再取到同通道证据。
  const events = [
    map(3, 31),
    sample(4, 40, thermalPc, 1),
    sample(5, 45, thermalPc, 1),
    trip(6, 50, 1),
    recovery(7, 55, 6),
  ];
  const work = await prepare('narrow-independent', events, { first: 1, large: false });
  const incident = work.analysis.incidents[0];
  assert.ok(incident.lookbackGap);
  assert.equal(incident.readiness, 'hold');
  assert.deepEqual(incident.reasons, ['lookback-gap']);
  const built = await buildNarrowPacket({
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: incident.sequence,
  });
  const result = replayNarrowPacket(built.packet);
  assert.equal(result.classification, 'independent-evidence-after-gap');
  assert.equal(result.gapsReplayed, 1);
  assert.deepEqual(result.provenance.map((point) => point.mapSequence), [3, 3]);
});

test('缺口抹掉关键装载且无新映射兜底，判为丢失关键装载并暂缓', async () => {
  // 序号 1、2（含关键装载）落入缺口，缺口在前窗内结束且之后再无映射证据。
  const events = [
    sample(3, 40, 0x2222n, 1),
    sample(4, 45, 0x2222n, 1),
    trip(5, 50, 1),
    recovery(6, 55, 5),
  ];
  const work = await prepare('narrow-lost-map', events, { first: 1, large: false });
  const incident = work.analysis.incidents[0];
  assert.deepEqual(incident.reasons, ['insufficient-attribution', 'lookback-gap']);
  const built = await buildNarrowPacket({
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: incident.sequence,
  });
  const result = replayNarrowPacket(built.packet);
  assert.equal(result.classification, 'critical-mapping-missing');
  assert.equal(result.readiness, 'hold');
  assert.deepEqual(result.reasons, ['insufficient-attribution', 'lookback-gap']);
});

test('前窗无缺口但采样映像本身无法定位，仍属连续装载语境并独立给出暂缓原因', async () => {
  const events = [
    map(1, 1),
    sample(2, 40, 0x3333n, 1),
    trip(3, 50, 1),
    recovery(4, 55, 3),
  ];
  const work = await prepare('narrow-symbol-gap', events, { large: false });
  const incident = work.analysis.incidents[0];
  assert.equal(incident.lookbackGap, null);
  assert.deepEqual(incident.reasons, ['insufficient-attribution']);
  const built = await buildNarrowPacket({
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: incident.sequence,
  });
  const result = replayNarrowPacket(built.packet);
  assert.equal(result.classification, 'continuous-mapping');
  assert.equal(result.readiness, 'hold');
});

test('恢复窗口内有缺口时保留恢复暂缓结论', async () => {
  const events = [
    map(1, 1),
    sample(2, 40, thermalPc, 1),
    sample(3, 45, thermalPc, 1),
    trip(4, 50, 1),
    recovery(6, 55, 4),
  ];
  const work = await prepare('narrow-recovery-gap', events, { large: false });
  const incident = work.analysis.incidents[0];
  assert.deepEqual(incident.reasons, ['recovery-gap']);
  const built = await buildNarrowPacket({
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: incident.sequence,
  });
  const result = replayNarrowPacket(built.packet);
  assert.equal(result.readiness, 'hold');
  assert.deepEqual(result.reasons, ['recovery-gap']);
  assert.equal(result.incident.recovery.sequence, 6);
});

test('伪造或借用的证据帧无法通过原包归属核验', async () => {
  const { events, sequence } = thermalScenario();
  const work = await prepare('narrow-tamper', events, { large: false });
  const built = await buildNarrowPacket({
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: sequence,
  });
  const forged = structuredClone(built.packet);
  const frameEntry = forged.body.frames.find((entry) => entry.sequence === sequence);
  const raw = Buffer.from(frameEntry.raw, 'base64');
  raw[29] ^= 0x80;
  frameEntry.raw = raw.toString('base64');
  forged.sha256 = documentHash(forged.body);
  assert.throws(() => replayNarrowPacket(forged), /叶子摘要不符/);
  const swapped = structuredClone(built.packet);
  const first = swapped.body.frames[0];
  first.leaf = 'a'.repeat(64);
  swapped.sha256 = documentHash(swapped.body);
  assert.throws(() => replayNarrowPacket(swapped), /叶子摘要不符/);
  assert.throws(() => replayNarrowPacket(built.packet, 'b'.repeat(64)), /摘要不匹配/);
});

test('登记索引本身被改写时窄包构建被拒绝', async () => {
  const { events, sequence } = thermalScenario();
  const work = await prepare('narrow-index-tamper', events, { large: false });
  const corruptIndex = structuredClone(work.index);
  corruptIndex.frames[0].offset += 7;
  await assert.rejects(buildNarrowPacket({
    analysis: work.analysis,
    index: corruptIndex,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: sequence,
  }), /叶子与登记索引不符|帧位置或摘要无效/);
});

test('原件被替换或截断时定位读取直接拒绝，不扩大读取量', async () => {
  const { events, sequence } = thermalScenario();
  const work = await prepare('narrow-source-tamper', events);
  const capturePath = join(work.bundle, 'capture.bin');
  const original = await readFile(capturePath);
  const altered = Buffer.from(original);
  altered[work.index.frames[1].offset + 5] ^= 0xff;
  await writeFile(capturePath, altered);
  await assert.rejects(buildNarrowPacket({
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: sequence,
  }), /叶子与登记索引不符/);
  await writeFile(capturePath, original.subarray(0, original.length - 100));
  await assert.rejects(buildNarrowPacket({
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: sequence,
  }), /字节数与登记索引不符/);
  await writeFile(capturePath, original);
});

test('同一停机重复抽取的窄包完全一致，便于重复回查', async () => {
  const { events, sequence } = thermalScenario();
  const work = await prepare('narrow-repeatable', events, { large: false });
  const options = {
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: sequence,
  };
  const first = await buildNarrowPacket(options);
  const second = await buildNarrowPacket(options);
  assert.equal(JSON.stringify(second.packet), JSON.stringify(first.packet));
  assert.equal(second.packet.sha256, first.packet.sha256);
});

test('定位读取器对超预算读取硬性计数并在越界时拒绝', async () => {
  const { events, sequence } = thermalScenario();
  const work = await prepare('narrow-reader', events, { large: false });
  const capturePath = join(work.bundle, 'capture.bin');
  const reader = await CountingReader.open(capturePath, work.index.bytes, 64);
  await assert.rejects(reader.read(0, 65), /超出窄包预算/);
  assert.equal(reader.readBytes, 65);
  await reader.close();
  await assert.rejects(CountingReader.open(capturePath, work.index.bytes - 1, BUDGET),
    /字节数与登记索引不符/);
});

test('即便停机前存在海量映射搅动，超预算的抽取也被硬性拦下而非整包读取', async () => {
  const events = [];
  let seq = 1;
  for (let index = 0; index < 6000; index++) {
    events.push(map(seq++, index * 2));
    events.push({ kind: 'unmap', sequence: seq, tick: BigInt(index * 2 + 1), pid: 1, start: mapEvent.start });
    seq++;
  }
  events.push(map(seq, 30000));
  seq++;
  events.push(sample(seq++, 30010, thermalPc, 1));
  events.push(sample(seq++, 30015, thermalPc, 1));
  const tripSequence = seq;
  events.push(trip(seq++, 30020, 1));
  events.push(recovery(seq, 30025, tripSequence));
  const work = await prepare('narrow-budget-hard', events, { large: false });
  assert.ok(work.index.bytes > BUDGET);
  await assert.rejects(buildNarrowPacket({
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: tripSequence,
  }), /超出窄包预算/);
});

test('窄包内映像按摘要与 build-id 双重核对，夹带映像被拒', async () => {
  const { events, sequence } = thermalScenario();
  const work = await prepare('narrow-image-tamper', events, { large: false });
  const built = await buildNarrowPacket({
    analysis: work.analysis,
    index: work.index,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: sequence,
  });
  const badImage = structuredClone(built.packet);
  const elf = Buffer.from(badImage.body.images[0].data, 'base64');
  elf[elf.length - 1] ^= 0x01;
  badImage.body.images[0].data = elf.toString('base64');
  badImage.sha256 = documentHash(badImage.body);
  assert.throws(() => replayNarrowPacket(badImage), /摘要不符/);
});

test('登记帧索引与分析的默克尔根断链时拒绝加载', async () => {
  const { events, sequence } = thermalScenario();
  const work = await prepare('narrow-root-link', events, { large: false });
  const otherRoot = digest(Buffer.from('different-trace'));
  const brokenIndex = { ...work.index, merkleRoot: otherRoot };
  await assert.rejects(buildNarrowPacket({
    analysis: work.analysis,
    index: brokenIndex,
    manifest: work.manifest,
    bundleDirectory: work.bundle,
    incidentSequence: sequence,
  }), /默克尔根与案件登记断链/);
});
