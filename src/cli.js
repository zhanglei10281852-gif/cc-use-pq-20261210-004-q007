import { pathToFileURL } from 'node:url';
import { analyzeBundleWithIndex } from './case/analysis.js';
import { auditHandover } from './case/audit.js';
import { readManifest } from './case/input.js';
import { buildNarrowPacket, crossCheckReplay, replayNarrowPacketFile } from './case/narrow.js';
import { CaseStore, verifyPacketFile, writeAtomicJson } from './case/store.js';

const USAGE = [
  '用法',
  '  charge-trace ingest <案件库> <采集包目录>',
  '  charge-trace inspect <案件库> <案件标识>',
  '  charge-trace decide <案件库> <案件标识> <预期版本> <请求标识> <停机序号> <复核人> <accept|hold> <说明>',
  '  charge-trace export <案件库> <案件标识> <移交包路径>',
  '  charge-trace verify <移交包路径> [预期摘要]',
  '  charge-trace audit <移交包路径> <采集包目录> [预期摘要]',
  '  charge-trace narrow <案件库> <案件标识> <停机序号> <采集包目录> <窄包路径>',
  '  charge-trace replay <窄包路径> [预期摘要] [案件库]',
].join('\n');

function ordinal(text, minimum, name) {
  const value = Number(text);
  if (!/^\d+$/.test(text) || !Number.isSafeInteger(value) || value < minimum) {
    throw new Error(`${name}必须为有效整数`);
  }
  return value;
}

const operations = {
  ingest: {
    parameters: [2],
    async run([root, bundle]) {
      const { analysis, index } = await analyzeBundleWithIndex(bundle);
      const store = new CaseStore(root);
      return store.register(analysis, index);
    },
  },
  inspect: {
    parameters: [2],
    run: ([root, id]) => new CaseStore(root).inspect(id),
  },
  decide: {
    parameters: [8],
    run([root, caseId, revision, id, incident, operator, action, note]) {
      const store = new CaseStore(root);
      return store.decide(caseId, ordinal(revision, 0, '版本'), {
        id,
        incident: ordinal(incident, 1, '停机序号'),
        operator,
        action,
        note,
      });
    },
  },
  export: {
    parameters: [3],
    run: ([root, id, destination]) => new CaseStore(root).export(id, destination),
  },
  audit: {
    parameters: [2, 3],
    run: ([packet, bundle, expected]) => auditHandover(packet, bundle, expected),
  },
  verify: {
    parameters: [1, 2],
    run: ([packet, expected]) => verifyPacketFile(packet, expected),
  },
  narrow: {
    parameters: [5],
    async run([root, caseId, incident, bundle, destination]) {
      const store = new CaseStore(root);
      const { analysis, index } = await store.loadIndex(caseId);
      const { manifest } = await readManifest(bundle);
      if (manifest.caseId !== caseId || manifest.station !== analysis.station) {
        throw new Error('采集包与登记案件或站点不同');
      }
      const built = await buildNarrowPacket({
        analysis,
        index,
        manifest,
        bundleDirectory: bundle,
        incidentSequence: ordinal(incident, 1, '停机序号'),
      });
      try {
        await writeAtomicJson(destination, built.packet, 48 * 1024 * 1024);
      } catch (error) {
        if (error.code !== 'EEXIST') {
          throw error;
        }
        const existing = await replayNarrowPacketFile(destination, built.packet.sha256);
        return {
          caseId,
          destination,
          packetSha256: built.packet.sha256,
          readBytes: built.readBytes,
          budgetBytes: built.budgetBytes,
          frameCount: built.frameCount,
          imageCount: built.imageCount,
          reused: true,
          classification: existing.classification,
        };
      }
      return {
        caseId,
        destination,
        packetSha256: built.packet.sha256,
        readBytes: built.readBytes,
        budgetBytes: built.budgetBytes,
        frameCount: built.frameCount,
        imageCount: built.imageCount,
        reused: false,
      };
    },
  },
  replay: {
    parameters: [1, 2, 3],
    async run([packet, expected, root]) {
      const result = await replayNarrowPacketFile(packet, expected);
      if (root === undefined) {
        return result;
      }
      const store = new CaseStore(root);
      const registered = await store.inspect(result.caseId);
      const { analysis } = await store.loadIndex(result.caseId);
      const check = crossCheckReplay(result, analysis);
      return {
        ...result,
        storeCrossCheck: check,
        currentRevision: registered.revision,
      };
    },
  },
};

export async function main(argv, stdout = process.stdout, stderr = process.stderr) {
  const [command, ...arguments_] = argv;
  if (command === '--help' && !arguments_.length) {
    stdout.write(USAGE + '\n');
    return 0;
  }
  const operation = Object.hasOwn(operations, command) && operations[command];
  if (!operation || !operation.parameters.includes(arguments_.length)) {
    stderr.write(USAGE + '\n');
    return 2;
  }
  try {
    const outcome = await operation.run(arguments_);
    stdout.write(JSON.stringify(outcome, null, 2) + '\n');
    return 0;
  } catch (error) {
    stderr.write(`操作失败：${error.message}\n`);
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await main(process.argv.slice(2));
}
