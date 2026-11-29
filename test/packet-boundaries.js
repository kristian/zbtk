import test from 'ava';

import parse, { parseZep } from 'zbtk/parse';
import { serialize } from '../codec.js';

test('Parsing delimits an unencrypted application payload before the WPAN checksum', t => {
  const data = Buffer.from('01002a0800341278560a010001060004010203180300341278566c14', 'hex');
  const packet = parse(data, 'wpan');
  t.deepEqual(packet.zbee_nwk.zbee_aps.zbee_zcl.attrs.map(attr => attr.id.toString('hex')), ['3412', '7856']);
  t.deepEqual(packet.fcs, Buffer.from('6c14', 'hex'));
  t.deepEqual(serialize(packet), data);
});

test('Standalone partial command layouts preserve an explicit undecoded suffix', t => {
  const data = Buffer.from('180704863412', 'hex');
  const packet = parse(data, 'zbee_zcl');
  t.deepEqual(packet.payload_tail, Buffer.from('3412', 'hex'));
  packet.cmd.tsn = 8;
  t.deepEqual(serialize(packet, 'zbee_zcl'), Buffer.from('180804863412', 'hex'));
});

test('A raw ZEP header accepts typed array views and retains optional reserved bytes', t => {
  const bytes = Uint8Array.from(Buffer.from('004558020113fffe0029d84f48995f78359c000a91aa0000005b0000000000000502003ffecb', 'hex')).subarray(1);
  const packet = parseZep(bytes);
  t.is(packet.reserved[3], 0x5b);
  t.false(Buffer.isBuffer(packet.wpan));
  t.true(packet.wpan instanceof Uint8Array);
  t.deepEqual(serialize(packet, 'zep'), Buffer.from(bytes));
});

test('Construct an APS routing table response with an opaque table body', t => {
  const packet = {
    fcf: Buffer.from([0]), fc: { ext_header: false, ack_req: false, security: false, ack_format: false, delivery: 0, type: 0 },
    dst: 0, cluster: Buffer.from('3280', 'hex'), profile: Buffer.alloc(2), src: 0, counter: 3,
    zbee_zdp: { seqno: 2, status: Buffer.from([0]), data: Buffer.from('0100013412007856', 'hex') }
  };
  const bytes = Buffer.from('000032800000000302000100013412007856', 'hex');
  t.deepEqual(serialize(packet, 'zbee_aps'), bytes);
  t.deepEqual(parse(bytes, 'zbee_aps'), packet);
});

test('A standalone unencrypted APS packet retains the unparsed command suffix', t => {
  const data = Buffer.from('0001060004010203180704863412', 'hex');
  const packet = parse(data, 'zbee_aps');
  t.deepEqual(packet.payload_tail, Buffer.from('3412', 'hex'));
  packet.payload_tail[0] = 0x11;
  t.deepEqual(serialize(packet, 'zbee_aps'), Buffer.from('0001060004010203180704861112', 'hex'));
});
