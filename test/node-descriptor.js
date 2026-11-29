import test from 'ava';

import parse from 'zbtk/parse';
import { serialize } from '../codec.js';

test('Decode the little-endian node descriptor and its two-byte server mask', t => {
  const bytes = Buffer.from('000002800000000120003412babd803412523412c12f785600', 'hex');
  const packet = parse(bytes, 'zbee_aps');
  const { node } = packet.zbee_zdp;
  t.deepEqual(node.freq, {
    reserved: 2, frag_support: true, user: true, complex: true, type: 2,
    eu_sub_ghz: true, mhz2400: false, mhz900: true, band_reserved: 1, mhz868: true, aps_flags: 5
  });
  t.is(node.max_incoming_transfer, 0x1234);
  t.is(node.max_outgoing_transfer, 0x5678);
  t.is(node.server.stack_compliance_revision, 23);
  t.true(node.server.pri_trust);
  t.true(node.server.nwk_mgr);
  t.is(node.server.reserved_7, 1);
  t.is(node.server.reserved_8, 1);
  t.deepEqual(serialize(packet, 'zbee_aps'), bytes);
  node.max_incoming_transfer = 0x2345;
  node.server.stack_compliance_revision = 24;
  t.deepEqual(serialize(packet, 'zbee_aps'), Buffer.from('000002800000000120003412babd803412524523c131785600', 'hex'));
});
