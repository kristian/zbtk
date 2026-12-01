import test from 'ava';

import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { env } from 'node:process';
import { PassThrough } from 'node:stream';
import { pks } from 'zbtk/crypto';
import parse from 'zbtk/parse';
import serialize from 'zbtk/serialize';
import './helpers/fixture-keys.js';

env.ZBTK_CAP_PASS_NO_EUI = '1'; // the fixture's destination is not in the address table

function pcap(wire) {
  const globalHeader = Buffer.from('d4c3b2a1020004000000000000000000ffff0000c3000000', 'hex');
  const record = Buffer.alloc(16);
  record.writeUInt32LE(wire.length, 8);
  record.writeUInt32LE(wire.length, 12);
  return Buffer.concat([globalHeader, record, wire]);
}

for (const [id, type] of [['02', 'ZCL_CMD_WRITE_ATTR'], ['03', 'ZCL_CMD_WRITE_ATTR_UNDIVIDED'], ['05', 'ZCL_CMD_WRITE_ATTR_NO_RSP']]) {
  test(`Capture emits the attributes written by ${type}`, async t => {
    const { process: capture } = await import('zbtk/cap');
    // a NWK-secured fixture frame, its ZCL payload replaced by a write of attribute 0x0012 (int16) = 2000
    const { wpan } = parse(Buffer.from(readFileSync('test/parse/zep/zcl_cmd_read_attr.hex', 'utf8'), 'hex'), 'zep');
    wpan.zbee_nwk.zbee_aps.zbee_zcl = parse(Buffer.from(`1042${id}120029d007`, 'hex'), 'zbee_zcl');
    const wire = serialize(wpan, 'wpan', { networkKey: pks[0] });

    const input = new PassThrough();
    const events = await capture(input, { emit: 'attribute', out: { log: false } });
    const attribute = once(events, 'attribute');
    input.end(pcap(wire));
    const [attr, context] = await attribute;
    t.is(context.type, type);
    t.true(context.write);
    t.is(attr.id.toString('hex'), '0012');
    t.is(attr.value, 2000);
  });
}
