#!/usr/bin/env node
import { mkdir, readFile, stat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { must, number } from '../policy/values.js';
import { openHandshake } from '../handshake/session.js';

const help = {
  usage: 'node bin/handshake.js 命令 参数',
  purpose: '医院接收端加密身份更换的本地合成握手审查：区分路由可达与握手承诺符合性',
  roles: {
    safety: '安全员：登记受保护服务的协议范围、接收端身份、阶段与调度组同意条件',
    observer: '可信观察登记员：导入来源可信的合成握手记录批次',
    duty: '值班员：读取逐连接准入结论与逐阶段判定'
  },
  commands: [
    'init 记录库 初始化文件',
    'policy 记录库 安全员 政策文件',
    'import 记录库 观察员 记录批次文件',
    'review 记录库 [阶段编号] [拓扑文件]',
    'status 记录库',
    'verify 记录库',
    'history 记录库 [起始位置] [页大小] [外部锚点]'
  ],
  verdicts: ['pass=已可以通过', 'route_problem=路由有问题',
    'handshake_mismatch=握手事实不符合', 'undecidable=尚缺可判定的事实']
};

async function input(file) {
  must(file, 'arguments', '需要本地 JSON 文件');
  const info = await stat(file);
  must(info.isFile() && info.size <= 1_048_576, 'input_size', '输入需要是 1 MiB 以内的文件');
  const data = await readFile(file);
  must(data.byteLength <= 1_048_576, 'input_size', '输入超过 1 MiB');
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data));
}

function amount(value) {
  must(/^\d+$/.test(value), 'arguments', '分页参数应为十进制整数');
  return number(Number(value), 0, Number.MAX_SAFE_INTEGER);
}

function arity(args, minimum, maximum = minimum) {
  must(args.length >= minimum && args.length <= maximum, 'arguments', '命令所需参数个数不匹配');
}

async function handle(api, action, args) {
  const [one, two, three] = args;
  switch (action) {
    case 'init':
      arity(args, 1);
      return api.initialize(await input(one));
    case 'policy':
      arity(args, 2);
      return api.setPolicy(one, await input(two));
    case 'import':
      arity(args, 2);
      return api.importBatch(one, await input(two));
    case 'review': {
      arity(args, 0, 2);
      const options = {};
      if (one !== undefined) {
        // 第一个可选参数优先按阶段编号解释；若它是本地 JSON 文件，则当作拓扑快照。
        const maybeFile = await stat(one).then(info => info.isFile() ? info : null, () => null);
        if (maybeFile) {
          must(two === undefined, 'arguments', '拓扑快照只能作为 review 的唯一可选文件参数');
          options.topology = await input(one);
        } else {
          options.stage = one;
          if (two !== undefined) options.topology = await input(two);
        }
      }
      return api.review(options);
    }
    case 'status':
      arity(args, 0);
      return api.status();
    case 'verify':
      arity(args, 0);
      return api.verifyRecords();
    case 'history': {
      arity(args, 0, 3);
      const cursor = {};
      if (one !== undefined) cursor.after = amount(one);
      if (two !== undefined) cursor.limit = amount(two);
      if (three !== undefined) cursor.anchor = three;
      return api.history(cursor);
    }
    default:
      must(false, 'arguments', '未知握手审查命令');
  }
}

async function main() {
  const [action, first, ...rest] = process.argv.slice(2);
  if (!action || action === '--help' || action === '-h') {
    return help;
  }
  must(help.commands.some(command => command.startsWith(action + ' ')) && first,
    'arguments', '需要已登记的握手审查命令和记录库路径');
  const file = resolve(first);
  if (action === 'init') {
    await mkdir(dirname(file), { recursive: true, mode: 0o700 });
  } else {
    const info = await stat(file);
    must(info.isFile(), 'input_database', '握手记录库不是文件');
  }
  const api = openHandshake(file);
  try {
    return await handle(api, action, rest);
  } finally {
    api.close();
  }
}

main().then(result => {
  console.log(JSON.stringify(result, null, 2));
  const stages = result?.stages ?? (result?.stage ? [result.stage] : []);
  if (stages.some(stage => stage.verdict !== 'pass')) process.exitCode = 2;
  if (result?.passed === false) process.exitCode = 2;
}).catch(error => {
  console.error(JSON.stringify({ error: error.code ?? 'input_error', message: error.message }));
  process.exitCode = 1;
});
