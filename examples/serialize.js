import assert from 'node:assert/strict';
import { parse } from '../parse.js';
import { serialize } from '../serialize.js';

// Temperature Measurement cluster, Report Attributes, MeasuredValue (0.01 °C).
const wire = Buffer.from('182a0a0000293408', 'hex');
const report = parse(wire, 'zbee_zcl');
assert.equal(report.attrs[0].value, 2100);
assert.deepEqual(serialize(report, 'zbee_zcl'), wire);

report.attrs[0].value = 2150;
assert.equal(serialize(report, 'zbee_zcl').toString('hex'), '182a0a0000296608');

// Build a Read Attributes request for MeasuredValue.
const request = {
  fcf: Buffer.from([0x00]),
  fc: { ddr: false, dir: 0, ms: false, type: 0 },
  cmd: { tsn: 43, id: Buffer.from([0x00]) },
  attrs: [{ id: Buffer.from([0x00, 0x00]) }]
};
assert.equal(serialize(request, 'zbee_zcl').toString('hex'), '002b000000');
