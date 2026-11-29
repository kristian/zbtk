import test from 'ava';

import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { PassThrough } from 'node:stream';

test('PAN filtering keeps opaque payloads out of capture packet events and MQTT', async t => {
  process.env.ZBTK_PARSE_FILTER_DST_PAN = '0000';
  const { process: capture } = await import('zbtk/cap');
  const wire = Buffer.from(readFileSync('test/parse/wpan/zdp_req_mgmt_lqi.hex', 'utf8'), 'hex');
  const globalHeader = Buffer.from('d4c3b2a1020004000000000000000000ffff0000c3000000', 'hex');
  const record = Buffer.alloc(16);
  record.writeUInt32LE(wire.length, 8);
  record.writeUInt32LE(wire.length, 12);
  const input = new PassThrough();
  const published = [];
  const client = { publishAsync: (topic, payload) => published.push(JSON.parse(payload)) };
  const events = await capture(input, { emit: 'packet', out: { log: false, mqtt: { client } } });
  const event = once(events, 'packet');
  const end = once(events, 'end');
  input.end(Buffer.concat([globalHeader, record, wire]));
  const [packet] = await event;
  await end;
  t.is(packet.dst_pan.toString('hex'), 'bf18');
  t.false(Object.hasOwn(packet, 'zbee_nwk'));
  t.false(Object.hasOwn(packet, 'filtered_remainder'));
  t.is(published.length, 1);
  t.deepEqual(published[0], JSON.parse(packet.toString()));
});
