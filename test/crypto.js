import test from 'ava';

import { decrypt, encrypt } from 'zbtk/crypto';


test('Authenticate an APS data header with an extended nonce and no key sequence', t => {
  const hex = value => Buffer.from(value, 'hex');
  const key = Buffer.alloc(16);
  const src64 = hex('0102030405060708');
  const scf = hex('20');
  const prefix = hex('2001000004010131');
  const aux = hex('202a0000000102030405060708');
  const aad = Buffer.concat([prefix, aux]);
  const plaintext = hex('182a0a0000293408');
  // AES-128-CCM with security level 5 in the nonce and AAD.
  const data = hex('35ff76fa00ddddf5'), mic = hex('6dd14392');
  t.deepEqual(encrypt(plaintext, key, src64, 42, scf, aad), { data, mic });
  t.deepEqual(decrypt(data, key, src64, 42, scf, aad, mic), plaintext);
});
