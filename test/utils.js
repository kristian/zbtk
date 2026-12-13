import test from 'ava';

import { compareHex, fromHex, jsonParse, jsonStringify } from 'zbtk/utils';

test('fromHex removes a given prefix and keeps reverse as its second argument', t => {
  t.deepEqual(fromHex('0x4947'), Buffer.from([0x49, 0x47]));
  t.deepEqual(fromHex('0x4947', true), Buffer.from([0x47, 0x49]));
  t.deepEqual(fromHex('0x4947', undefined, true), Buffer.from([0x47, 0x49]));
  t.deepEqual(fromHex('#4947', '#'), Buffer.from([0x49, 0x47]));
  t.deepEqual(fromHex('#4947', '#', true), Buffer.from([0x47, 0x49]));
  t.deepEqual(fromHex('0x4947', ''), Buffer.from([0x04, 0x94]), 'without a prefix to remove, the 0 of 0x is a digit');
});

test('Hex strings and Buffers compare by their bytes, regardless of case and prefix', t => {
  t.is(compareHex('0xF62C', '0xf62c'), 0);
  t.is(compareHex('f62c', Buffer.from([0xf6, 0x2c])), 0);
  t.is(compareHex(Buffer.from([0xf6, 0x2c]), '0xF62C'), 0);
  t.is(compareHex('28-DB-A7-FF-FE-23-C0-0E', '28dba7fffe23c00e'), 0);
  t.is(compareHex('0x4947', '0xF62C'), -1);
  t.is(compareHex(Buffer.from([0xf6, 0x2c]), '0x4947'), 1);
  t.not(compareHex('0xF62C', '0xF62C00'), 0);
  t.is(compareHex('#F62C', Buffer.from([0xf6, 0x2c]), '#'), 0);
});

test('JSON byte views, empty buffers and numeric tags are reversible', t => {
  const values = [new Uint8Array([8, 7, 6]).subarray(1), Buffer.alloc(0), -2n, NaN, -0, Infinity, -Infinity];
  const json = jsonStringify(values);
  t.deepEqual(jsonParse(json), [Buffer.from([7, 6]), ...values.slice(1)]);
  t.true(Buffer.isBuffer(values[1]));
  t.deepEqual(jsonParse('{"$hex":"abcd","description":"bytes"}'), Buffer.from('abcd', 'hex'));
  t.throws(() => jsonParse('{"$hex":"a"}'));
  t.throws(() => jsonParse('{"$bigint":9007199254740992}'));
});
