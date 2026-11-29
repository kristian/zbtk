import test from 'ava';

import getCluster from 'zbtk/cluster';
import parse from 'zbtk/parse';
import serialize from 'zbtk/serialize';
import { jsonParse } from 'zbtk/utils';

test('Parse typed attribute values', t => {
  const stateText = getCluster(0x0014).attr(0x000e);
  const text = { elementType: 0x42, elements: ['ON', 'OFF'] };
  const wire = Buffer.from('420200024f4e034f4646', 'hex');
  t.deepEqual(stateText.encode(text), wire);
  t.deepEqual(stateText.decode(wire), text);

  const frame = Buffer.concat([Buffer.from('1801013400860e000048', 'hex'), wire, Buffer.from('20000042ff', 'hex')]);
  const packet = parse(frame, 'zbee_zcl');
  t.deepEqual(packet.attrs, [
    { id: Buffer.from('3400', 'hex'), status: Buffer.from([0x86]) },
    { id: Buffer.from('0e00', 'hex'), status: Buffer.from([0]), type: Buffer.from([0x48]), value: text },
    { id: Buffer.from('2000', 'hex'), status: Buffer.from([0]), type: Buffer.from([0x42]), value: null }
  ]);
  t.deepEqual(jsonParse(packet.toString()).attrs, packet.attrs);
  t.deepEqual(serialize(packet, 'zbee_zcl'), frame);
});

test('Decode the discovery-complete flag independently of the attribute list', t => {
  const parseResponse = flag => parse(Buffer.from([0x18, 1, 0x0d, flag, 0, 0, 0x20]), 'zbee_zcl');
  const partial = parseResponse(0), complete = parseResponse(1);
  t.false(partial.discovery_complete);
  t.true(complete.discovery_complete);
  t.deepEqual(partial.attrs, complete.attrs);
  complete.discovery_complete = false;
  t.deepEqual(serialize(complete, 'zbee_zcl'), Buffer.from('18010d00000020', 'hex'));
  const noncanonical = parseResponse(0xff);
  t.is(noncanonical.discovery_complete_raw, 0xff);
  t.deepEqual(serialize(jsonParse(noncanonical.toString()), 'zbee_zcl'), Buffer.from('18010dff000020', 'hex'));
});

test('Preserve noncanonical attribute bytes while accepting edits', t => {
  const wire = Buffer.from('1801023400420180', 'hex');
  const packet = parse(wire, 'zbee_zcl');
  t.is(packet.attrs[0].value, '\ufffd');
  t.deepEqual(packet.attrs[0].attribute_bytes, Buffer.from('0180', 'hex'));
  t.deepEqual(serialize(jsonParse(packet.toString()), 'zbee_zcl'), wire);
  packet.attrs[0].value = 'A';
  t.deepEqual(serialize(packet, 'zbee_zcl'), Buffer.from('1801023400420141', 'hex'));
});
