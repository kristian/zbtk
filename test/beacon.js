import test from 'ava';

import { crc } from 'zbtk/hash';
import parse from 'zbtk/parse';
import { serialize } from '../codec.js';

test('Decode the WPAN superframe and Zigbee beacon bit fields', t => {
  const body = Buffer.from('00802ede8cd63e5374000000a5d6000102030405060734567809', 'hex');
  const bytes = Buffer.concat([body, crc(body, 0, 0)]);
  const packet = parse(bytes, 'wpan');
  t.is(packet.beacon_order, 3);
  t.is(packet.superframe_order, 5);
  t.false(packet.assoc_permit);
  t.true(packet.bcn_coord);
  t.is(packet.superframe_reserved, 1);
  t.true(packet.battery_ext);
  t.is(packet.cap, 4);
  const beacon = packet.zbee_beacon;
  t.is(beacon.version, 10);
  t.is(beacon.profile, 5);
  t.true(beacon.end_dev);
  t.is(beacon.depth, 10);
  t.true(beacon.router);
  t.is(beacon.reserved, 2);
  t.deepEqual(serialize(packet, 'wpan'), bytes);
});
