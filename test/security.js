import test from 'ava';

import fs from 'node:fs';
import { env } from 'node:process';
import { pks } from 'zbtk/crypto';
import parse from 'zbtk/parse';
import serialize from 'zbtk/serialize';
import './helpers/fixture-keys.js';

test('Encrypt edited payloads with an explicitly selected key', t => {
  const data = Buffer.from(fs.readFileSync('test/parse/zep/zcl_cmd_read_attr.hex', 'utf8'), 'hex');
  const packet = parse(data, 'zep');
  const key = pks.find(networkKey => serialize(packet, 'zep', { networkKey }).equals(data));
  t.truthy(key);
  packet.wpan.zbee_nwk.sec.counter++;
  packet.wpan.zbee_nwk.zbee_aps.zbee_zcl.cmd.tsn ^= 1;
  t.throws(() => serialize(packet, 'zep'), { message: /networkKey/ });
  const encoded = serialize(packet, 'zep', { networkKey: key });
  t.false(encoded.equals(data));
  const decoded = parse(encoded, 'zep');
  t.is(decoded.wpan.zbee_nwk.zbee_aps.zbee_zcl.cmd.tsn, packet.wpan.zbee_nwk.zbee_aps.zbee_zcl.cmd.tsn);
  t.is(decoded.wpan.zbee_nwk.sec.counter, packet.wpan.zbee_nwk.sec.counter);
});

test.serial('Verify nested secured layers and explicitly retained failed decryption', t => {
  const fixture = name => Buffer.from(fs.readFileSync(`test/parse/zep/${name}.hex`, 'utf8'), 'hex');
  const outer = parse(fixture('zcl_cmd_read_attr'), 'zep');
  const inner = parse(fixture('aps_cmd_transport_key'), 'zep').wpan.zbee_nwk.zbee_aps;
  outer.wpan.zbee_nwk.zbee_aps = inner;
  delete outer.length;
  outer.wpan.zbee_nwk.sec.counter++;
  inner.sec.counter++;
  const options = { networkKey: pks[0], apsKey: pks[1] };
  const data = serialize(outer, 'zep', options);
  const decoded = parse(data, 'zep');
  t.deepEqual(decoded.wpan.zbee_nwk.zbee_aps.cmd, inner.cmd);
  t.deepEqual(serialize(decoded, 'zep'), data);

  data[data.length - 6] ^= 1;
  t.throws(() => parse(data, 'zep'));
  const previous = env.ZBTK_PARSE_FAIL_DECRYPT;
  try {
    delete env.ZBTK_PARSE_FAIL_DECRYPT;
    const opaque = parse(data, 'zep');
    t.true(Buffer.isBuffer(opaque.wpan.zbee_nwk.data));
    t.deepEqual(serialize(opaque, 'zep'), data);
  } finally {
    env.ZBTK_PARSE_FAIL_DECRYPT = previous;
  }
});

test('Parse and serialize APS commands without APS security, e.g. Verify Key', t => {
  const data = Buffer.from(fs.readFileSync('test/parse/zep/zcl_cmd_read_attr.hex', 'utf8'), 'hex');
  const packet = parse(data, 'zep');
  const networkKey = pks.find(key => serialize(packet, 'zep', { networkKey: key }).equals(data));
  const cmd = { id: Buffer.from([0x0f]), key_type: Buffer.from([0x04]), src: Buffer.alloc(8, 0x11), key_hash: Buffer.alloc(16, 0x22) };
  packet.wpan.zbee_nwk.zbee_aps = {
    fcf: Buffer.from([0x41]), fc: { ext_header: false, ack_req: true, security: false, delivery: 0, ack_format: false, type: 1 }, counter: 7, cmd
  };
  delete packet.length;
  packet.wpan.zbee_nwk.sec.counter++;
  const decoded = parse(serialize(packet, 'zep', { networkKey }), 'zep');
  t.deepEqual(decoded.wpan.zbee_nwk.zbee_aps.cmd, cmd);

  // a command without a decoder keeps its payload
  const other = { id: Buffer.from([0x08]) };
  packet.wpan.zbee_nwk.zbee_aps.cmd = other;
  packet.wpan.zbee_nwk.payload_tail = Buffer.from([0x04]);
  const kept = parse(serialize(packet, 'zep', { networkKey }), 'zep').wpan.zbee_nwk;
  t.deepEqual(kept.zbee_aps.cmd, other);
  t.deepEqual(kept.payload_tail, Buffer.from([0x04]));
});
