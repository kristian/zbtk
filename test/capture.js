import test from 'ava';

import fs from 'node:fs';
import { env } from 'node:process';
import { pks } from 'zbtk/crypto';
import { crc } from 'zbtk/hash';
import parse from 'zbtk/parse';
import serialize from 'zbtk/serialize';
import { jsonParse } from 'zbtk/utils';
import { codecFixtures } from './helpers/codec-fixtures.js';
import './helpers/fixture-keys.js';

test.serial('Round trip fixtures with opaque security payloads and temporary parse fields', t => {
  const keys = pks.slice();
  const previous = env.ZBTK_PARSE_KEEP_TEMP;
  try {
    for (const configured of [keys, []]) {
      pks.splice(0, pks.length, ...configured);
      for (const keep of [false, true]) {
        if (keep) {
          env.ZBTK_PARSE_KEEP_TEMP = '1';
        } else {
          delete env.ZBTK_PARSE_KEEP_TEMP;
        }
        for (const { path, type } of codecFixtures) {
          const data = Buffer.from(fs.readFileSync(`${path}.hex`, 'utf8'), 'hex');
          const packet = parse(Buffer.from(data), type);
          t.deepEqual(serialize(packet, type), data, path);
          t.deepEqual(serialize(jsonParse(packet.toString()), type), data, path);
        }
      }
    }
  } finally {
    pks.splice(0, pks.length, ...keys);
    if (previous === undefined) {
      delete env.ZBTK_PARSE_KEEP_TEMP;
    } else {
      env.ZBTK_PARSE_KEEP_TEMP = previous;
    }
  }
});

test.serial('Honor the FCS and security-control capture modes', t => {
  const packet = parse(Buffer.from(fs.readFileSync('test/parse/zep/zcl_cmd_read_attr.hex', 'utf8'), 'hex'), 'zep');
  const sec = packet.wpan.zbee_nwk.sec;
  sec.counter++;
  sec.sc.sec_level = 5;
  sec.scf = Buffer.from([(sec.scf[0] & 0xf8) | 5]);
  const priorWire = env.ZBTK_CRYPTO_NO_WIRE_WORKAROUND;
  const priorFcs = env.ZBTK_PARSE_SKIP_FCS_CHECK;
  try {
    env.ZBTK_CRYPTO_NO_WIRE_WORKAROUND = '1';
    const data = serialize(packet, 'zep', { networkKey: pks[0] });
    t.deepEqual(serialize(parse(data, 'zep'), 'zep'), data);
    env.ZBTK_PARSE_SKIP_FCS_CHECK = '1';
    const wpan = Buffer.from('020005ffff', 'hex');
    t.deepEqual(serialize(parse(wpan)), wpan);
  } finally {
    for (const [name, value] of Object.entries({ ZBTK_CRYPTO_NO_WIRE_WORKAROUND: priorWire, ZBTK_PARSE_SKIP_FCS_CHECK: priorFcs })) {
      if (value === undefined) {
        delete env[name];
      } else {
        env[name] = value;
      }
    }
  }
});

test('ZEP frame lengths and CRC-mode checksums follow edits', t => {
  const packet = parse(Buffer.from(fs.readFileSync('test/parse/zep/wpan_ack.hex', 'utf8'), 'hex'), 'zep');
  packet.lqi_mode = 1;
  packet.wpan.seq_no++;
  const wire = serialize(packet, 'zep');
  const body = wire.subarray(32, -2);
  t.deepEqual(wire.subarray(-2), crc(body, 0, 0));
  packet.length++;
  t.throws(() => serialize(packet, 'zep'), { message: /ZEP length/ });
});
