import test from 'ava';

import fs from 'node:fs';
import parse from 'zbtk/parse';
import serialize from 'zbtk/serialize';
import './helpers/fixture-keys.js';

test('Serialize constructed and edited typed packets', t => {
  const packet = {
    fcf: new Uint8Array([0x18]), fc: { ddr: true, dir: 1, ms: false, type: 0 },
    cmd: { tsn: 7, id: Buffer.from([4]) }, status: Buffer.from([0x86])
  };
  t.deepEqual(serialize(packet, 'zbee_zcl'), Buffer.from('18070486', 'hex'));
  packet.cmd.tsn = 8;
  t.deepEqual(serialize(packet, 'zbee_zcl'), Buffer.from('18080486', 'hex'));
});

test('Serialize individual security and application layers with their enclosing fields', t => {
  const data = Buffer.from(fs.readFileSync('test/parse/zep/zdp_req_active_ep.hex', 'utf8'), 'hex');
  const { zbee_nwk: nwk } = parse(data, 'zep').wpan;
  const network = serialize(nwk, 'zbee_nwk');
  t.deepEqual(parse(network, 'zbee_nwk'), nwk);
  const aps = nwk.zbee_aps;
  const application = serialize(aps, 'zbee_aps');
  t.deepEqual(parse(application, 'zbee_aps'), aps);
  const zdp = serialize(aps.zbee_zdp, 'zbee_zdp', { cluster: aps.cluster });
  t.true(application.subarray(-zdp.length).equals(zdp));
  t.throws(() => serialize(aps.zbee_zdp, 'zbee_zdp'), { message: /cluster/ });
  const headerLength = network.length - application.length - 4 - 14;
  const secured = serialize({ sec: nwk.sec, zbee_aps: aps }, 'zbee_nwk_secure', {
    aadPrefix: network.subarray(0, headerLength), frameType: nwk.fc.type
  });
  t.deepEqual(secured, network.subarray(headerLength));
});
