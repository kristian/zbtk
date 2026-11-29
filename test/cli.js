import test from 'ava';

import { execFile } from 'node:child_process';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { env } from 'node:process';
import { pks } from 'zbtk/crypto';
import { parseZep } from 'zbtk/parse';
import serialize from 'zbtk/serialize';
import { jsonParse, jsonStringify } from 'zbtk/utils';
import './helpers/fixture-keys.js';

function cli(args, input, settings = {}) {
  return new Promise((resolve, reject) => {
    const child = execFile(process.execPath, ['cli.js', ...args], {
      encoding: 'utf8', env: { ...env, ...settings }, maxBuffer: 4 * 1024 * 1024
    }, (err, output) => err ? reject(err) : resolve(output.trim()));
    child.stdin.end(input);
  });
}

test('CLI rejects missing required input on an open, silent pipe', async t => {
  const result = await new Promise(resolve => {
    // Keep stdin open, as when the parent redirects an unused pipe.
    execFile(process.execPath, ['cli.js', 'parse'], { timeout: 10000 }, (err, stdout, stderr) => {
      resolve({ code: err?.code, stderr });
    });
  });
  t.is(result.code, 1);
  t.regex(result.stderr, /Missing positional argument/);
});

for (const [type, name] of [
  ['zep', 'wpan_beacon'],
  ['zep', 'zcl_cmd_discover_attr_rsp'],
  ['zep', 'zdp_rsp_node_desc'],
  ['wpan', 'zdp_rsp_mgmt_lqi'],
  ['zbee_zcl', 'zcl_cmd_config_report_timeout']
]) {
  test.serial('CLI JSON round trip for ' + name, async t => {
    const keys = { ZBTK_CRYPTO_PKS: pks.map(key => key.toString('hex')).join(',') };
    const hex = fs.readFileSync(`test/parse/${type}/${name}.hex`, 'utf8').trim();
    const packet = await cli(['parse', '-t', type], hex, keys);
    t.is(await cli(['serialize', '-t', type], packet, keys), hex.toLowerCase());
  });
}

test('CLI serialize accepts positional JSON, BigInts and multi-chunk stdin', async t => {
  const hex = '180102340027ffffffffffffff7f';
  const packet = await cli(['parse', '-t', 'zbee_zcl', hex]);
  t.is(jsonParse(packet).attrs[0].value, 0x7fffffffffffffffn);
  t.is(await cli(['serialize', '-t', 'zbee_zcl', packet]), hex);
  t.is(await cli(['serialize', '-t', 'zbee_zcl'], ' '.repeat(90000) + packet), hex);
});

test('CLI serialize accepts enclosing cluster context for a standalone ZDP request', async t => {
  const dir = fs.mkdtempSync(join(tmpdir(), 'zbtk-options-'));
  const file = join(dir, 'options.json');
  t.teardown(() => {
    fs.unlinkSync(file);
    fs.rmdirSync(dir);
  });
  fs.writeFileSync(file, '{"cluster":{"$hex":"0500"}}');
  const packet = '{"seqno":1,"nwk_addr":{"$hex":"3412"}}';
  t.is(await cli(['serialize', '-t', 'zbee_zdp', '--options-file', file], packet), '013412');
});

test('Packet JSON retains a filtered payload and raw ZEP header fields', async t => {
  const hex = fs.readFileSync('test/parse/zep/zcl_cmd_read_attr.hex', 'utf8').trim();
  const filter = { ZBTK_PARSE_FILTER_DST_PAN: '0000' };
  const json = await cli(['parse', '-t', 'zep'], hex, filter);
  t.true(Buffer.isBuffer(jsonParse(json).wpan.filtered_remainder));
  t.is(await cli(['serialize', '-t', 'zep'], json), hex.toLowerCase());
  const data = Buffer.from(hex, 'hex');
  data[25] = 91;
  const raw = parseZep(data);
  t.true(Buffer.isBuffer(raw.wpan));
  t.deepEqual(serialize(raw, 'zep'), data);
  t.deepEqual(serialize(jsonParse(jsonStringify(raw)), 'zep'), data);
});
