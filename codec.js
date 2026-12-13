import { env } from 'node:process';
import { Buffer } from 'node:buffer';
import { isDeepStrictEqual } from 'node:util';
import { Parser } from 'binary-parser-codec';
import { pks, decrypt, encrypt } from './crypto.js';
import { crc, key as hashKey } from './hash.js';
import { fromHex, jsonStringify } from './utils.js';
import { types } from './type.js';

const writing = Symbol('serialization options');
const empty = Buffer.alloc(0);
const zeroBits = { encoder: (value = 0) => value };

// A reserved field has a canonical zero value. Keep other spellings for an exact round trip.
function reserved(name, length) {
  const zero = length ? Buffer.alloc(length) : 0;
  return {
    formatter(value) {
      if (length ? !zero.equals(value) : value !== 0) {
        this[name] = value;
      }
      return value;
    },
    encoder() { return this[name] ?? zero; }
  };
}

function boolField(name) {
  const rawName = name + '_raw';
  return {
    formatter(value) {
      if (value > 1) {
        this[rawName] = value;
      }
      return !!value;
    },
    encoder(value) {
      if (typeof value !== 'boolean') {
        throw new TypeError('Expected a boolean for ' + name);
      }
      const raw = this[rawName];
      if (value && raw === 0) {
        throw new RangeError(rawName + ' cannot encode true as zero');
      }
      return value ? (raw ?? 1) : 0;
    }
  };
}

const boolean = {
  formatter: Boolean,
  encoder(value) {
    if (typeof value !== 'boolean') {
      throw new TypeError('Expected a boolean flag');
    }
    return Number(value);
  }
};

const formatters = {
  datetime: buffer => buffer, // TODO
  hoist: function(object) {
    if (object.$hoist) {
      Object.assign(this, object.$hoist);
      return this;
    }

    return object;
  },
  unwrap: function(array) {
    return array.map(item => item.$unwrap || item);
  }
};

function optional(name, options) {
  if (!options) {
    options = name;
    name = undefined;
  }

  return {
    tag: function() {
      return (typeof options.tag === 'string' ?
        this[options.tag] : options.tag.apply(this)) ? 1 : 0;
    },
    formatter: options.formatter,
    defaultChoice: options.default || new Parser(), // empty parser / don't include anything
    choices: {
      1: name ? new Parser().nest(name, {
        type: options.type
      }) : options.type
    }
  };
}

function assertFunction(text, fn) {
  const textFunction = function() {
    return fn.apply(this, arguments);
  };
  textFunction.toString = function() {
    return typeof text === 'function' ? text.apply(this, arguments) : text;
  };
  return textFunction;
}

function parent(context, field) {
  while (context) {
    if (field in context) {
      return context[field];
    } else {
      context = context.$parent;
    }
  }

  return undefined;
}

function reading(type) {
  return optional({
    type,
    tag() { return !this.$root[writing]; }
  });
}

function securityKey(key, id) {
  if (id === 2) {
    return hashKey(key, 0x00);
  }
  if (id === 3) {
    return hashKey(key, 0x02);
  }
  return key;
}

const payloadTail = new Parser().buffer('$payloadTail', {
  readUntil: 'eof',
  formatter(bytes) {
    if (bytes.length) {
      this.payload_tail = bytes;
    }
    return bytes;
  },
  encoder() { return this.payload_tail ?? empty; }
});

function decodedPayload(name, type) {
  return new Parser().useContextVars().nest(name, { type }).nest({ type: payloadTail });
}

function generateSecureParser(name, choices) {
  const keyOption = name === 'zbee_nwk_secure' ? 'networkKey' : 'apsKey';
  const opaque = new Parser().buffer('data', { readUntil: 'eof' });
  const header = new Parser()
    .buffer('scf', { length: 1 })
    .seek(-1)
    .nest('sc', {
      type: new Parser()
        .skipBits(1)
        .bit1('verified_fc')
        .bit1('ext_nonce', boolean)
        .bit2('key_id')
        .bit3('sec_level')
    })
    .uint32le('counter')
    .buffer('src64', { length: 8 })
    .choice(optional({
      tag() { return this.sc.key_id === 1; },
      type: new Parser().uint8('key_seqno')
    }))
    .choice(reading(new Parser().pointer('mic', {
      offset() { return this.$parent.$micOffset; },
      type: new Parser().buffer('data', { length: 4 }),
      formatter: parser => parser.data
    })));

  return new Parser().namely(name).useContextVars()
    .saveOffset('$securityStart')
    .choice(reading(new Parser().buffer('$micOffset', {
      readUntil: 'eof',
      formatter(remaining) {
        return this.$securityStart + remaining.length - 4;
      }
    })))
    .nest('sec', { type: header })
    .saveOffset('$dataOffset')
    .choice(reading(new Parser().choice(optional({
      tag: () => pks.length,
      type: new Parser().pointer('$aad', {
        offset() { return parent(this, '$zbee_aadStart'); },
        type: new Parser().buffer('data', {
          length() { return parent(this, '$dataOffset') - parent(this, '$zbee_aadStart'); }
        }),
        formatter: parser => parser.data
      })
    }))))
    .wrapped({
      length() {
        if (this.$root[writing]) {
          return this.$encodedLength;
        }
        return this.$micOffset - this.$dataOffset;
      },
      wrapper(bytes) {
        this.$data = bytes;
        const { sc, scf, src64, counter, mic } = this.sec;
        let lastError;
        for (const key of pks) {
          try {
            this.$decrypt = decrypt(bytes, securityKey(key, sc.key_id), src64, counter, scf, this.$aad, mic);
            this.$data = this.$decrypt;
            return this.$data;
          } catch (err) {
            lastError = err;
          }
        }
        if (lastError) {
          if (env.ZBTK_PARSE_FAIL_DECRYPT) {
            throw lastError;
          }
          this.$decrypt = 'DECRYPT_FAIL';
        }
        return bytes;
      },
      type: new Parser().choice({
        tag() {
          const decrypted = this.$root[writing] ? this.data === undefined : Buffer.isBuffer(this.$decrypt);
          if (!decrypted) {
            return 0xF;
          }
          const frameType = parent(this, 'fc')?.type ?? this.$root[writing]?.frameType;
          if (frameType === undefined) {
            throw new TypeError('A standalone secure payload requires its enclosing frameType');
          }
          return frameType;
        },
        choices: { ...choices, 0xF: opaque }
      }),
      unwrapper(bytes, cursor) {
        this.$encodedLength = bytes.length;
        const { sc, scf, src64, counter, mic } = this.sec;
        if (this.data !== undefined) {
          if (this.cmd || this.zbee_aps || this.payload_tail) {
            throw new TypeError('Provide ciphertext or a decoded payload for a secure frame');
          }
          this.$mic = mic;
          return bytes;
        }
        const aadStart = parent(this, '$zbee_aadStart');
        const prefix = this.$root[writing].aadPrefix;
        if (aadStart === undefined && !(prefix instanceof Uint8Array)) {
          throw new TypeError('A standalone secure payload requires the enclosing header bytes in aadPrefix');
        }
        const aad = aadStart === undefined ? Buffer.concat([prefix, cursor.slice(this.$securityStart)]) : Buffer.from(cursor.slice(aadStart));
        const supplied = this.$root[writing][keyOption];
        const keys = supplied ? [supplied] : pks;
        for (const key of keys) {
          const result = encrypt(bytes, securityKey(key, sc.key_id), src64, counter, scf, aad);
          if (supplied || (!mic && keys.length === 1) || result.mic.equals(mic ?? empty)) {
            this.$mic = result.mic;
            return result.data;
          }
        }
        throw new Error('Provide ' + keyOption + ' to serialize this decrypted payload');
      }
    })
    .buffer('$mic', { length: 4, encoder() { return this.$mic; } });
}

function attributeType(type) {
  const codec = types.data[type[0]];
  if (!codec) {
    throw new RangeError('Unsupported ZCL attribute type ' + type[0]);
  }
  return codec;
}

// Only replacement characters and NaNs can have multiple wire spellings in these codecs.
function ambiguousAttribute(value) {
  if (typeof value === 'string') {
    return value.includes('\ufffd');
  }
  if (value && typeof value === 'object' && !Buffer.isBuffer(value)) {
    return Object.values(value).some(ambiguousAttribute);
  }
  return Number.isNaN(value);
}

function zdpCluster(context) {
  const cluster = context.$parent?.cluster ?? context.$root[writing]?.cluster;
  if (!(cluster instanceof Uint8Array) || cluster.length !== 2) {
    throw new TypeError('A standalone ZDP packet requires the two-byte APS cluster');
  }
  return cluster[0] | (cluster[1] << 8);
}

const zclAttrValueParser = new Parser()
  .choice(reading(new Parser().buffer('$valueLength', {
    readUntil: 'eof',
    formatter(buffer) {
      const codec = attributeType(this.type);
      const { value, offset } = codec.read(buffer);
      if (ambiguousAttribute(value)) {
        const raw = buffer.subarray(0, offset);
        if (!codec.encode(value).equals(raw)) {
          this.attribute_bytes = raw;
        }
      }
      this.$attributeValue = value;
      return offset;
    }
  })))
  .buffer('value', {
    length: '$valueLength',
    formatter() { return this.$attributeValue; },
    encoder(value) {
      const codec = attributeType(this.type);
      const raw = this.attribute_bytes;
      const bytes = raw && isDeepStrictEqual(codec.decode(raw), value) ? raw : codec.encode(value);
      this.$valueLength = bytes.length;
      return bytes;
    }
  });

// Capability Information
const cinfoParser = new Parser()
  .bit1('alloc', boolean)
  .bit1('security', boolean)
  .bit2('$capabilityReserved', reserved('capability_reserved'))
  .bit1('idle_rx', boolean)
  .bit1('power', boolean)
  .bit1('fdd', boolean)
  .bit1('alt_coord', boolean);

// ZigBee Cluster Library Attributes
// ATTENTION: cannot be made into a named sub-parser, as type must be a Parser object if the variable name is omitted
const zclAttrsParser = new Parser()
  .array('attrs', {
    readUntil: 'eof',
    type: new Parser()
      .buffer('id', { length: 2 })
      .choice({
        tag: function() {
          return this.$parent.cmd.id[0] !== 0x00 ? 1 : 0; // Read Attributes
        },
        defaultChoice: new Parser(), // optional
        choices: {
          1: new Parser()
            .choice({
              tag: function() { return this.$parent.cmd.id[0]; },
              defaultChoice: new Parser(), // optional
              choices: { 0x01: new Parser().buffer('status', { length: 1 }) } // Read Attributes Response
            })
            .choice(optional({
              tag: function() { return !this.status?.[0]; },
              type: new Parser()
                .buffer('type', { length: 1 })
                .choice(optional({
                  tag: function() { return this.type[0] !== 0x00; },
                  type: zclAttrValueParser
                }))
            }))
        }
      })
  });

const parsers = {};

// ZigBee Device Profile
parsers.zbee_zdp = new Parser()
  .namely('zbee_zdp')
  .useContextVars()
  .uint8('seqno')
  .choice(optional({
    tag: function() {
      return zdpCluster(this) & 0x8000; // Responses
    },
    type: new Parser()
      .buffer('status', { length: 1 }) // le
  }))
  .choice({
    tag: function() {
      return zdpCluster(this);
    },
    choices: {
      0x0000: new Parser() // Network Address Request
        .buffer('ext_addr', { length: 8 }) // le
        .buffer('req_type', { length: 1 })
        .uint8('index'),
      0x8000: new Parser() // Network Address Response
        .buffer('ext_addr', { length: 8 }) // le
        .buffer('nwk_addr', { length: 2 }), // le

      0x0001: new Parser() // Ext. Device ID Request
        .buffer('nwk_addr', { length: 2 }) // le
        .buffer('req_type', { length: 1 })
        .uint8('index'),
      0x8001: new Parser() // Ext. Device ID Response
        .buffer('ext_addr', { length: 8 }) // le
        .buffer('nwk_addr', { length: 2 }), // le

      0x0002: new Parser() // Node Descriptor Request
        .buffer('nwk_addr', { length: 2 }), // le
      0x8002: new Parser() // Node Descriptor Response
        .buffer('nwk_addr', { length: 2 }) // le
        .nest('node', {
          type: new Parser()
            .nest('freq', {
              type: new Parser()
                .bit2('reserved', zeroBits)
                .bit1('frag_support', boolean)
                .bit1('user', boolean)
                .bit1('complex', boolean)
                .bit3('type')
                .bit1('eu_sub_ghz', boolean)
                .bit1('mhz2400', boolean)
                .bit1('mhz900', boolean)
                .bit1('band_reserved', zeroBits)
                .bit1('mhz868', boolean)
                .bit3('aps_flags', zeroBits)
            })
            .nest('cinfo', { type: cinfoParser })
            .buffer('manufacturer', { length: 2 }) // le
            .uint8('max_buffer')
            .uint16le('max_incoming_transfer')
            .nest('server', {
              type: new Parser()
                .bit1('reserved_7', zeroBits)
                .bit1('nwk_mgr', boolean)
                .bit1('bak_disc', boolean)
                .bit1('pri_disc', boolean)
                .bit1('bak_bind', boolean)
                .bit1('pri_bind', boolean)
                .bit1('bak_trust', boolean)
                .bit1('pri_trust', boolean)
                .bit7('stack_compliance_revision')
                .bit1('reserved_8', zeroBits)
            })
            .uint16le('max_outgoing_transfer')
            .nest('dcf', {
              type: new Parser()
                .bit6('$descriptorReserved', reserved('descriptor_reserved'))
                .bit1('esdla', boolean)
                .bit1('eaela', boolean)
            })
        }),

      0x0004: new Parser() // Simple Descriptor Request
        .buffer('nwk_addr', { length: 2 }) // le
        .uint8('endpoint'),
      0x8004: new Parser() // Simple Descriptor Response
        .buffer('nwk_addr', { length: 2 })
        .uint8('simple_length')
        .buffer('simple_desc', { length: 'simple_length' }),

      0x0005: new Parser() // Active Endpoint Request
        .buffer('nwk_addr', { length: 2 }), // le
      0x8005: new Parser() // Active Endpoint Response
        .buffer('nwk_addr', { length: 2 }) // le
        .uint8('ep_count')
        .array('endpoints', {
          length: 'ep_count',
          type: 'uint8'
        }),

      0x0006: new Parser() // Match Descriptor Request
        .buffer('nwk_addr', { length: 2 }) // le
        .buffer('profile', { length: 2 }) // le
        .uint8('in_count')
        .array('in_clusters', {
          length: 'in_count',
          type: new Parser()
            .buffer('$unwrap', { length: 2 }), // le
          encoder: items => items.map($unwrap => ({ $unwrap })),
          formatter: formatters.unwrap
        })
        .uint8('out_count')
        .array('out_clusters', {
          length: 'out_count',
          type: new Parser()
            .buffer('$unwrap', { length: 2 }), // le
          encoder: items => items.map($unwrap => ({ $unwrap })),
          formatter: formatters.unwrap
        }),
      0x8006: new Parser() // Match Descriptor Response
        .buffer('nwk_addr', { length: 2 }) // le
        .uint8('ep_count')
        .array('endpoints', {
          length: 'ep_count',
          type: 'uint8'
        }),

      0x0013: new Parser() // Device Announcement
        .buffer('nwk_addr', { length: 2 }) // le
        .buffer('ext_addr', { length: 8 }) // le
        .nest('cinfo', { type: cinfoParser }),

      0x001f: new Parser() // Parent Announce
        .uint8('n_children')
        .array('children', {
          length: 'n_children',
          type: new Parser()
            .buffer('ext_addr', { length: 8 }) // le
        }),

      0x0021: new Parser() // Bind Request
        .buffer('src64', { length: 8 }) // le
        .uint8('src_ep')
        .buffer('cluster', { length: 2 }) // le
        .buffer('addr_mode', { length: 1 })
        .buffer('dst64', { length: 8 }) // le
        .uint8('dst_ep'),
      0x8021: new Parser(), // Bind Response

      0x0031: new Parser() // LQI Request
        .uint8('index'),
      0x8031: new Parser() // LQI Response
        .uint8('table_size')
        .uint8('index')
        .uint8('table_count')
        .array('entries', {
          length: 'table_count',
          type: new Parser()
            .buffer('extended_pan', { length: 8 }) // le
            .buffer('ext_addr', { length: 8 }) // le
            .buffer('addr', { length: 2 }) // le
            .bit1('$neighborReserved', reserved('neighbor_reserved'))
            .bit3('relationship')
            .bit2('idle_rx', boolField('idle_rx'))
            .bit2('type')
            .bit6('$joiningReserved', reserved('joining_reserved'))
            .bit2('permit_joining', boolField('permit_joining'))
            .uint8('depth')
            .uint8('lqi')
        }),

      0x0032: new Parser() // Routing Table Request
        .uint8('index'),
      0x8032: new Parser() // Routing Table Response
        .choice(optional({
          tag: function() {
            return this.status[0] === 0x00;
          },
          type: new Parser()
            .buffer('data', { readUntil: 'eof' }).seek(function() { return this.data.length; }) // TODO
        })),

      0x0034: new Parser() // Leave Request
        .buffer('ext_addr', { length: 8 }) // le
        .nest('leave', {
          type: new Parser()
            .bit1('rejoin', boolean)
            .bit1('remove', boolean)
            .bit6('$leaveReserved', reserved('leave_reserved'))
        }),
      0x8034: new Parser(), // Leave Response

      0x0036: new Parser() // Permit Join Request
        .uint8('duration')
        .uint8('significance')
    }
  });

// ZigBee Cluster Library
parsers.zbee_zcl = new Parser()
  .namely('zbee_zcl')
  .useContextVars()
  .buffer('fcf', { length: 1 }) // frame control field
  .seek(-1)
  .nest('fc', {
    type: new Parser()
      .skipBits(3)
      .bit1('ddr', boolean)
      .bit1('dir')
      .bit1('ms', boolean)
      .bit2('type')
  })
  .nest('cmd', {
    type: new Parser()
      .choice({
        tag: function() { return this.$parent.fc.ms ? 1 : 0; },
        defaultChoice: new Parser(), // optional
        choices: { 1: new Parser().buffer('mc', { length: 2 }) } // manufacturer code
      })
      .uint8('tsn')
      .buffer('id', { length: 1 })
      .choice({
        tag: function() { return this.id[0]; },
        defaultChoice: new Parser(), // optional
        choices: {
          0x0b: new Parser() // Default Response
            .buffer('id_rsp', { length: 1 })
        }
      })
  })
  .choice({
    tag: function() { return this.cmd.id[0]; },
    choices: {
      0x00: zclAttrsParser, // Read Attributes
      0x01: zclAttrsParser, // Read Attributes Response
      0x02: zclAttrsParser, // Write Attributes
      0x03: zclAttrsParser, // Write Attributes Undivided
      0x04: new Parser() // Write Attributes Response
        .buffer('status', { length: 1 }),
      0x05: zclAttrsParser, // Write Attributes No Response
      0x06: new Parser() // Configure Reporting
        .buffer('attrs', {
          readUntil: 'eof',
          formatter(bytes) {
            if (env.ZBTK_PARSE_KEEP_TEMP) {
              this.$attrs = [];
            }
            return bytes;
          },
          encoder: value => value
        })
        .seek(function() { return this.attrs.length; }),
      0x07: new Parser() // Configure Reporting Response
        .buffer('status', { length: 1 }),
      0x0a: zclAttrsParser, // Report Attributes
      0x0b: new Parser() // Default Response
        .buffer('status', { length: 1 }),
      0x0c: new Parser() // Discover Attributes
        .buffer('start', { length: 2 })
        .uint8('maxnum'),
      0x0d: new Parser() // Discover Attributes Response
        .uint8('discovery_complete', boolField('discovery_complete'))
        .array('attrs', {
          readUntil: 'eof',
          type: new Parser()
            .buffer('attr_id', { length: 2 })
            .buffer('type', { length: 1 })
        }),
      0x12: new Parser() // Discover Commands Received Response
        .buffer('dis', { length: 1 })
        .array('cs', {
          readUntil: 'eof',
          type: new Parser()
            .buffer('$unwrap', { length: 1 }),
          encoder: items => items.map($unwrap => ({ $unwrap })),
          formatter: formatters.unwrap
        })
    }
  });

// ZigBee Application Support Layer Command Frame
parsers.zbee_aps_cmd = new Parser()
  .namely('zbee_aps_cmd')
  .useContextVars()
  .buffer('id', { length: 1 })
  .choice({
    tag: function() { return this.id[0]; },
    choices: {
      0x05: new Parser() // Transport Key
        .buffer('key_type', { length: 1 })
        .buffer('key', { length: 16 })
        .uint8('seqno')
        .buffer('dst', { length: 8 })
        .buffer('src', { length: 8 }),
      0x0f: new Parser() // Verify Key
        .buffer('key_type', { length: 1 })
        .buffer('src', { length: 8 })
        .buffer('key_hash', { length: 16 }),
      0x10: new Parser() // Confirm Key
        .buffer('status', { length: 1 })
        .buffer('key_type', { length: 1 })
        .buffer('dst', { length: 8 })
    },
    defaultChoice: new Parser() // other commands keep their payload in payload_tail
  });

// ZigBee Secure / Encrypted Application Support Layer Frame
parsers.zbee_aps_secure = generateSecureParser('zbee_aps_secure', {
  0x0: new Parser().buffer('payload_tail', { // opaque decrypted APS data
    readUntil: 'eof',
    encoder: (value = empty) => value
  }),
  0x1: decodedPayload('cmd', 'zbee_aps_cmd')
});

// ZigBee Application Support Layer Data
parsers.zbee_aps = new Parser()
  .namely('zbee_aps')
  .useContextVars()
  .saveOffset('$zbee_aadStart')
  .buffer('fcf', { length: 1 }) // frame control field
  .seek(-1)
  .nest('fc', {
    type: new Parser()
      .bit1('ext_header', boolean)
      .bit1('ack_req', boolean)
      .bit1('security', boolean)
      .bit1('ack_format', boolean)
      .bit2('delivery')
      .bit2('type')
  })
  .choice(optional({
    tag: function() {
      // if either 0x0 / Data, or 0x2 / Ack with ack_format not set to parse endpoint data
      return this.fc.type === 0x0 || (this.fc.type === 0x2 && !this.fc.ack_format) ? 1 : 0;
    },
    type: new Parser()
      .uint8('dst')
      .buffer('cluster', { length: 2 })
      .buffer('profile', { length: 2 })
      .uint8('src')
  }))
  .uint8('counter')
  .choice({
    tag: function() { return this.fc.security ? 0xF : this.fc.type; },
    formatter: formatters.hoist,
    encoder: value => value,
    choices: {
      0x1: new Parser().nest('cmd', { type: 'zbee_aps_cmd' }), // Cmd, without APS security (e.g. Verify Key)
      0xF: new Parser().nest('$hoist', {
        encoder() { return this; },
        type: 'zbee_aps_secure'
      })
    },
    defaultChoice: new Parser()
      .choice({
        tag: 'fc.type',
        choices: {
          0x02: new Parser() // Ack
        },
        defaultChoice: new Parser()
          .choice({
            tag: function() {
              return this.profile.readUInt16LE(0);
            },
            choices: {
              0x0000: new Parser() // Zigbee Device Profile (ZDP)
                .nest('zbee_zdp', {
                  type: 'zbee_zdp'
                })
            },
            defaultChoice: new Parser()
              .choice({
                tag: function() {
                  return this.cluster.readUInt16LE(0);
                },
                defaultChoice: new Parser() // all ZCL clusters
                  .choice({
                    tag: 'fc.type',
                    choices: {
                      0x00: new Parser().nest('zbee_zcl', { // Data
                        type: 'zbee_zcl'
                      }),
                      0x02: new Parser() // Ack
                    }
                  }),
                choices: {
                  0x0019: new Parser() // ignore OTA Upgrade cluster messages for now / TODO
                    .buffer('data', { readUntil: 'eof' }).seek(function() { return this.data.length; })
                }
              })
          })
      })
  });

// ZigBee Network Layer Command Frame
parsers.zbee_nwk_cmd = new Parser()
  .namely('zbee_nwk_cmd')
  .useContextVars()
  .buffer('id', { length: 1 })
  .choice({
    tag: function() { return this.id[0]; },
    choices: {
      0x01: new Parser().nest('route', { // Mandy-to-One Route Request
        type: new Parser().nest('opts', {
          type: new Parser()
            .bit1('$routeReservedHigh', reserved('route_reserved_high'))
            .bit1('mcast', boolean)
            .bit1('dest_ext', boolean)
            .bit2('many2one')
            .bit3('$routeReservedLow', reserved('route_reserved_low'))
        })
          .uint8('id')
          .buffer('dest', { length: 2 })
          .uint8('cost')
      }),
      0x02: new Parser() // Route Reply
        .nest('opts', {
          type: new Parser()
            .bit1('$replyReservedHigh', reserved('reply_reserved_high'))
            .bit1('mcast', boolean)
            .bit1('resp_ext', boolean)
            .bit1('orig_ext', boolean)
            .bit4('$replyReservedLow', reserved('reply_reserved_low'))
        })
        .nest('route', {
          type: new Parser()
            .uint8('id')
            .buffer('orig', { length: 2 }) // le
            .buffer('resp', { length: 2 }) // le
            .uint8('cost')
            .choice(optional({
              tag: function() { return this.$parent.opts.orig_ext; },
              type: new Parser()
                .buffer('orig_ext', { length: 8 }) // le
            }))
            .choice(optional({
              tag: function() { return this.$parent.opts.resp_ext; },
              type: new Parser()
                .buffer('resp_ext', { length: 8 }) // le
            }))
        }),
      0x03: new Parser() // Network Status
        .buffer('status', { length: 1 })
        .nest('route', {
          type: new Parser()
            .buffer('dest', { length: 2 }) // le
        }),
      0x04: new Parser() // Leave
        .nest('leave', {
          type: new Parser()
            .bit1('children', boolean)
            .bit1('request', boolean)
            .bit1('rejoin', boolean)
            .bit5('$leaveReserved', reserved('leave_reserved'))
        }),
      0x05: new Parser().nest('relay', { // Route Record
        type: new Parser()
          .uint8('count')
          .array('relay', {
            length: 'count',
            type: new Parser()
              .buffer('$unwrap', { length: 2 }), // le
            encoder: items => items.map($unwrap => ({ $unwrap })),
            formatter: formatters.unwrap
          })
      }),
      0x06: new Parser() // Rejoin Request
        .nest('cinfo', { type: cinfoParser }),
      0x07: new Parser() // Rejoin Response
        .buffer('addr', { length: 2 }) // le
        .buffer('status', { length: 1 }),
      0x08: new Parser().nest('link', { // Link Status
        type: new Parser()
          .bit1('$linkReserved', reserved('link_reserved'))
          .bit1('last', boolean)
          .bit1('first', boolean)
          .bit5('count')
          .array('items', {
            length: 'count',
            type: new Parser()
              .buffer('address', { length: 2 }) // le
              .bit1('$outgoingReserved', reserved('outgoing_reserved'))
              .bit3('outgoing_cost')
              .bit1('$incomingReserved', reserved('incoming_reserved'))
              .bit3('incoming_cost')
          })
      }),
      0x0b: new Parser() // End Device Timeout Request
        .int8('ed_tmo_req')
        .buffer('ed_config', { length: 1 }),
      0x0c: new Parser() // End Device Timeout Response
        .buffer('status', { length: 1 })
        .nest('ed_prnt_info', {
          type: new Parser()
            .bit5('$timeoutReserved', reserved('timeout_reserved'))
            .bit1('power_negotiation_supported', boolean)
            .bit1('ed_tmo_req_keepalive', boolean)
            .bit1('mac_data_poll_keepalive', boolean)
        })
    }
  });

// ZigBee Command Frame
parsers.zbee_cmd = new Parser()
  .namely('zbee_cmd')
  .useContextVars()
  .buffer('id', { length: 1 })
  .choice({
    tag: function() { return this.id[0]; },
    choices: {
      0x01: new Parser() // Association Request
        .bit1('alloc_addr', boolean)
        .bit1('sec_capable', boolean)
        .bit2('$associationReserved', reserved('association_reserved'))
        .bit1('idle_rx', boolean)
        .bit1('power_src')
        .bit1('device_type')
        .bit1('alt_coord', boolean),
      0x02: new Parser() // Association Response
        .nest('assoc', {
          type: new Parser()
            .buffer('addr', { length: 2 }) // le
            .buffer('status', { length: 1 })
        }),
      0x04: new Parser(), // Data Request
      0x05: new Parser() // Route Record
        .uint8('relay_count')
        .buffer('relay_device', { length: 2 }),
      0x07: new Parser() // Beacon Request
    }
  });

// ZigBee Secure / Encrypted Network Layer Frame
parsers.zbee_nwk_secure = generateSecureParser('zbee_nwk_secure', {
  0x0: decodedPayload('zbee_aps', 'zbee_aps'),
  0x1: decodedPayload('cmd', 'zbee_nwk_cmd')
});

// ZigBee Network Layer Data
parsers.zbee_nwk = new Parser()
  .namely('zbee_nwk')
  .useContextVars()
  .saveOffset('$zbee_aadStart')
  .buffer('fcf', { length: 2 }) // le
  .seek(-2)
  .nest('fc', {
    type: new Parser()
      .bit2('discovery')
      .bit4('proto_version')
      .bit2('type')
      .skipBits(2)
      .bit1('end_device_initiator', boolean)
      .bit1('ext_src', boolean)
      .bit1('ext_dst', boolean)
      .bit1('src_route', boolean)
      .bit1('security', boolean)
      .bit1('multicast', boolean)
  })
  .buffer('dst', { length: 2 }) // le
  .buffer('src', { length: 2 }) // le
  .uint8('radius')
  .uint8('seqno')
  .choice({
    tag: function() { return this.fc.src_route ? 1 : 0; },
    defaultChoice: new Parser(), // optional
    choices: {
      1: new Parser().nest('relay', {
        type: new Parser()
          .uint8('count')
          .uint8('index')
          .array('relay', {
            length: 'count',
            type: new Parser()
              .buffer('$unwrap', { length: 2 }), // le
            encoder: items => items.map($unwrap => ({ $unwrap })),
            formatter: formatters.unwrap
          })
      })
    }
  })
  .choice({
    tag: function() { return this.fc.ext_dst ? 1 : 0; },
    defaultChoice: new Parser(), // optional
    choices: { 1: new Parser().buffer('dst64', { length: 8 }) } // le
  })
  .choice({
    tag: function() { return this.fc.ext_src ? 1 : 0; },
    defaultChoice: new Parser(), // optional
    choices: { 1: new Parser().buffer('src64', { length: 8 }) } // le
  })
  .choice({
    tag: function() { return this.fc.security ? 0xF : this.fc.type; },
    formatter: formatters.hoist,
    encoder: value => value,
    choices: {
      0x0: new Parser().nest('zbee_aps', { // Data
        type: 'zbee_aps'
      }),
      0x1: new Parser().nest('cmd', { // Cmd
        type: 'zbee_nwk_cmd'
      }),
      0xF: new Parser().nest('$hoist', {
        encoder() { return this; },
        type: 'zbee_nwk_secure'
      })
    }
  })
  .choice(optional({
    tag() {
      if (this.$root[writing]) {
        return this.trailer !== undefined;
      }
      return !this.fc.security && !this.zbee_aps?.fc.security;
    },
    type: new Parser().buffer('$trailer', {
      readUntil: 'eof',
      formatter(bytes) {
        if (bytes.length) {
          this.trailer = bytes;
        }
        return bytes;
      },
      encoder() { return this.trailer; }
    })
  }));

// ZigBee Beacon
parsers.zbee_beacon = new Parser()
  .namely('zbee_beacon')
  .useContextVars()
  .buffer('protocol', { length: 1 })
  .bit4('version')
  .bit4('profile')
  .bit1('end_dev', boolean)
  .bit4('depth')
  .bit1('router', boolean)
  .bit2('reserved', zeroBits)
  .buffer('ext_panid', { length: 8 }) // le
  .buffer('tx_offset', { length: 3 }) // le,
  .buffer('update_id', { length: 1 });

export const BROADCAST_PAN_ID = Buffer.from([0xff, 0xff]);

let filterDstPan;
if (env.ZBTK_PARSE_FILTER_DST_PAN) {
  // the endianess in ZigBee packets is reversed, compared to what commonly displayed to the user
  filterDstPan = fromHex(env.ZBTK_PARSE_FILTER_DST_PAN, /* reverse = */true);
  if (filterDstPan?.length !== 2) {
    console.warn(`Invalid filter destination PAN ID: ${env.ZBTK_PARSE_FILTER_DST_PAN}, no filter will be applied`);
    filterDstPan = undefined;
  }
}

// IEEE 802.15.4 Low-Rate Wireless PAN (WPAN)
parsers.wpan = new Parser()
  .namely('wpan')
  .useContextVars()
  .saveOffset('$wpanStart')
  .choice(reading(new Parser()
    .pointer('$wpanData', {
      offset: '$wpanStart',
      type: new Parser()
        .buffer('data', { readUntil: 'eof' }),
      formatter: parser => parser.data // do not nest pointer
    })
    .buffer('$wpanLength', {
      length: 0,
      formatter: function() {
        return this.$wpanData.length;
      }
    })))
  .buffer('fcf', { length: 2 }) // frame control field
  .seek(-2)
  .nest('fc', {
    type: new Parser()
      .bit1('reserved', boolean)
      .bit1('pan_id_compression', boolean)
      .bit1('ack_request', boolean)
      .bit1('pending', boolean)
      .bit1('security', boolean)
      .bit3('type')
      .bit2('src_addr_mode')
      .bit2('version')
      .bit2('dst_addr_mode')
      .bit1('ie_present', boolean)
      .bit1('seqno_suppression', boolean)
  })
  .choice({
    tag: function() { return this.fc.seqno_suppression ? 1 : 0; },
    choices: {
      0: new Parser()
        .uint8('seq_no'),
      1: new Parser()
    }
  })
  .choice({
    tag: 'fc.type',
    choices: {
      0x2: new Parser() // Ack
    },
    defaultChoice: new Parser()
      /* Implements Table 7-6 of IEEE 802.15.4-2015
        *
        *      Destination Address  Source Address  Destination PAN ID  Source PAN ID   PAN ID Compression
        *-------------------------------------------------------------------------------------------------
        *  1.  Not Present          Not Present     Not Present         Not Present     0
        *  2.  Not Present          Not Present     Present             Not Present     1
        *  3.  Present              Not Present     Present             Not Present     0
        *  4.  Present              Not Present     Not Present         Not Present     1
        *
        *  5.  Not Present          Present         Not Present         Present         0
        *  6.  Not Present          Present         Not Present         Not Present     1
        *
        *  7.  Extended             Extended        Present             Not Present     0
        *  8.  Extended             Extended        Not Present         Not Present     1
        *
        *  9.  Short                Short           Present             Present         0
        * 10.  Short                Extended        Present             Present         0
        * 11.  Extended             Short           Present             Present         0
        *
        * 12.  Short                Extended        Present             Not Present     1
        * 13.  Extended             Short           Present             Not Present     1
        * 14.  Short                Short           Present             Not Present     1
        */
      .choice(optional({
        tag: function() {
          if (this.fc.version === 0x0 || this.fc.version === 0x1) { // IEEE Std 802.15.4-2003, IEEE Std 802.15.4-2005
            if (this.fc.dst_addr_mode !== 0x0 && this.fc.src_addr_mode !== 0x0) {
              return true;
            } else if (this.fc.pan_id_compression) {
              return false; // invalid pan_id_compression!
            } else {
              return this.fc.dst_addr_mode !== 0x0 && this.fc.src_addr_mode === 0x0;
            }
          } else if (this.fc.version === 0x2) { // IEEE Std 802.15.4-2015, determine based on Table 7-6
            if (this.fc.type === 0x0 || this.fc.type === 0x1 || this.fc.type === 0x2 || this.fc.type === 0x3) { // Beacon, Data, Ack or Cmd
              return !( // define the conditions where the Dst. PAN ID is *NOT* present
                (this.fc.dst_addr_mode === 0x0 && this.fc.src_addr_mode === 0x0 && !this.fc.pan_id_compression) || // row 1.
                (this.fc.dst_addr_mode !== 0x0 && this.fc.src_addr_mode === 0x0 && this.fc.pan_id_compression) || // row 4.
                (this.fc.dst_addr_mode === 0x0 && this.fc.src_addr_mode !== 0x0) || // row 5. + 6.
                (this.fc.dst_addr_mode === 0x3 && this.fc.src_addr_mode === 0x3 && this.fc.pan_id_compression) // row 8.
              );
            }
          }

          return false;
        },
        type: new Parser()
          .buffer('dst_pan', { length: 2 }) // le
      }))
      .choice({
        tag: 'fc.dst_addr_mode',
        choices: {
          0x0: new Parser(), // None
          0x2: new Parser() // Short
            .buffer('dst16', { length: 2 }), // le
          0x3: new Parser() // Long / Ext.
            .buffer('dst64', { length: 8 }) // le
        }
      })
      .choice(optional({
        tag: function() {
          if (this.fc.version === 0x0 || this.fc.version === 0x1) { // IEEE Std 802.15.4-2003, IEEE Std 802.15.4-2005
            if (this.fc.dst_addr_mode !== 0x0 && this.fc.src_addr_mode !== 0x0) {
              return !this.fc.pan_id_compression;
            } else if (this.fc.pan_id_compression) {
              return false; // invalid pan_id_compression!
            } else {
              return this.fc.dst_addr_mode === 0x0 && this.fc.src_addr_mode !== 0x0;
            }
          } else if (this.fc.version === 0x2) { // IEEE Std 802.15.4-2015, determine based on Table 7-6
            if (this.fc.type === 0x0 || this.fc.type === 0x1 || this.fc.type === 0x2 || this.fc.type === 0x3) { // Beacon, Data, Ack or Cmd
              return ( // define the conditions where the Src. PAN ID *IS* present
                (this.fc.dst_addr_mode === 0x0 && this.fc.src_addr_mode !== 0x0 && !this.fc.pan_id_compression) || // row 5.
                (this.fc.dst_addr_mode === 0x2 && this.fc.src_addr_mode === 0x2 && !this.fc.pan_id_compression) || // row 9.
                (this.fc.dst_addr_mode === 0x2 && this.fc.src_addr_mode === 0x3 && !this.fc.pan_id_compression) || // row 10.
                (this.fc.dst_addr_mode === 0x3 && this.fc.src_addr_mode === 0x2 && !this.fc.pan_id_compression) // row 11.
              );
            }
          }

          return false;
        },
        type: new Parser()
          .buffer('src_pan', { length: 2 }) // le
      }))
      .choice({
        tag: 'fc.src_addr_mode',
        choices: {
          0x0: new Parser(), // None
          0x2: new Parser() // Short
            .buffer('src16', { length: 2 }), // le
          0x3: new Parser() // Long / Ext.
            .buffer('src64', { length: 8 }) // le
        }
      })
      .choice(optional({
        tag: function() { // filter dst_pan
          if (this.$root[writing]) {
            this.$filterDstPan = this.filtered_remainder !== undefined;
            return !this.$filterDstPan;
          }
          let dstPan;
          if (!filterDstPan || !(dstPan = this.dst_pan) || BROADCAST_PAN_ID.equals(dstPan) || filterDstPan.equals(dstPan)) {
            return true; // continue parsing
          }

          this.$filterDstPan = true; // mark that the dst_pan was filtered, so we can skip the FCS check later
          return false;
        },
        type: new Parser()
          .choice({
            tag: 'fc.type',
            choices: {
              0x0: new Parser() // Beacon
                .bit4('superframe_order')
                .bit4('beacon_order')
                .bit1('assoc_permit', boolean)
                .bit1('bcn_coord', boolean)
                .bit1('superframe_reserved', zeroBits)
                .bit1('battery_ext', boolean)
                .bit4('cap')
                .buffer('gts', { length: 2 })
                .nest('zbee_beacon', { type: 'zbee_beacon' }),
              0x1: new Parser().saveOffset('$nwkStart').wrapped({
                length() {
                  return this.$root[writing] ? this.$nwkLength : this.$wpanLength - (this.$nwkStart - this.$wpanStart) - 2;
                },
                // Nested EOF fields and security MIC offsets stop before the WPAN FCS.
                wrapper: bytes => bytes,
                unwrapper(bytes) {
                  this.$nwkLength = bytes.length;
                  return bytes;
                },
                type: new Parser().nest('zbee_nwk', { type: 'zbee_nwk' })
              }),
              0x3: new Parser() // Command
                .nest('cmd', { type: 'zbee_cmd' })
            }
          })
      }))
  })
  .choice(optional({
    tag() { return this.$filterDstPan; },
    type: new Parser().saveOffset('$filteredStart').buffer('filtered_remainder', {
      length() {
        return this.$root[writing] ? this.filtered_remainder.length : this.$wpanLength - (this.$filteredStart - this.$wpanStart) - 2;
      }
    })
  }))
  .buffer('fcs', {
    length: 2,
    encoder(value, cursor) {
      if (this.$captureMetadata || env.ZBTK_PARSE_SKIP_FCS_CHECK || this.$filterDstPan) {
        return value;
      }
      this.$wpanData = Buffer.from(cursor.slice(this.$wpanStart));
      this.$wpanLength = this.$wpanData.length + 2;
      return crc(this.$wpanData, 0x0000, 0x0000);
    },
    assert: assertFunction('a mismatch to the calculated CRC', function(fcs) {
      // provide the option to skip the FCS check, as sometimes frames come with a CC24xx metadata instead of a FCS (i.e. some sniffers validate the CRC
      // themselves and replace the FCS with other data, such as LQI / RSSI). in case the packet is part of a ZEP, the FCS is checked when encoding the ZEP package.
      // otherwise calculate the CRC-16/CCITT style for the IEEE 802.15.4 FCS (xor-in & out = 0x0000, poly = 0x1021)
      return env.ZBTK_PARSE_SKIP_FCS_CHECK || this.$filterDstPan || parent(this, '$zep') || fcs.equals(crc(this.$wpanData.subarray(0, this.$wpanLength - 2), 0x0000, 0x0000));
    })
  });

// ZigBee Encapsulation Protocol
const zepParser = new Parser()
  .useContextVars()
  .buffer('$zep', { // mark ZEP packages (to determine "length" for WPAN)
    length: 0,
    encoder() {
      this.$zep = true;
      return empty;
    },
    formatter: function() {
      return true;
    }
  })
  .string('protocol_id', { length: 2 })
  .uint8('version')
  .bit8('type')
  .uint8('channel_id')
  .uint16('device_id')
  .bit8('lqi_mode')
  .uint8('lqi')
  .buffer('time', { length: 8, formatter: formatters.datetime, encoder: value => value })
  .uint32('seqno')
  .buffer('$reserved', { length: 10, ...reserved('reserved', 10) })
  .uint8('length');

parsers.zep = new Parser()
  .namely('zep')
  .useContextVars()
  .nest({ type: zepParser })
  .nest('wpan', { type: 'wpan' });

// Some commands decode only a fixed prefix. A standalone frame gives the remaining bytes an exact boundary.
const standaloneParsers = {};
for (const type of ['zbee_zcl', 'zbee_zdp', 'zbee_aps_cmd', 'zbee_nwk_cmd', 'zbee_cmd', 'zbee_beacon']) {
  standaloneParsers[type] = decodedPayload('', parsers[type]);
}

// Secured APS payloads already retain their suffix inside the authenticated section.
standaloneParsers.zbee_aps = new Parser().useContextVars().nest({ type: parsers.zbee_aps })
  .choice(optional({ tag() { return !this.fc.security; }, type: payloadTail }));

const zepWpanBufferParser = new Parser()
  .useContextVars()
  .nest({ type: zepParser })
  .buffer('wpan', { readUntil: 'eof' });

/**
 * Parse ZigBee Encapsulation Protocol (ZEP) packet data, without parsing the included IEEE 802.15.4
 * Low-Rate Wireless PAN (WPAN) packet, which will be returned as a raw buffer.
 *
 * @param {Buffer} data the packet data to parse
 * @returns {object} the parsed packet data
 */
export function parseZep(data) {
  const result = zepWpanBufferParser.parse(data);
  delete result.$reserved;
  return result;
}

/**
 * Parse ZigBee packet data.
 *
 * By default it will parse the data as a IEEE 802.15.4 Low-Rate Wireless PAN (WPAN) packet.
 * Other packet types, like ZigBee Encapsulation Protocol (ZEP) packets, can be parsed by specifying the type.
 *
 * @param {Buffer} data the packet data to parse
 * @param {string} [type='wpan'] the type of packet to parse
 * @returns {object} the parsed packet data
 */
export function parse(data, type = 'wpan') {
  if (!Object.hasOwn(parsers, type)) {
    throw new TypeError(`Unknown packet type: ${type}`);
  }

  const parser = standaloneParsers[type] || parsers[type];
  const result = Object.defineProperty(parser.parse(data), 'toString', {
    value: function() { return jsonStringify(this); },
    configurable: true
  });

  if (env.ZBTK_PARSE_KEEP_TEMP) {
    return result;
  }

  // deep clean up / remove any $ temporary fields / variables from the result
  removeTempFields(result);
  return result;
}

function removeTempFields(object) {
  for (const key of Object.keys(object)) {
    const child = object[key];
    if (key.startsWith('$')) {
      delete object[key];
    } else if (child && typeof child === 'object' && !ArrayBuffer.isView(child)) {
      removeTempFields(child);
    }
  }
}

// Keep the public representation and the encoder's temporary cursor state independent.
function packetValue(value) {
  if (value instanceof Uint8Array) {
    return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  }
  if (Array.isArray(value)) {
    return value.map(packetValue);
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }

  return Object.fromEntries(Object.entries(value)
    .filter(([key]) => !key.startsWith('$'))
    .map(([key, child]) => [key, packetValue(child)]));
}

/**
 * Serialize a packet using the same definitions as the binary parser.
 *
 * @param {object} packet application-level packet
 * @param {string} [type='wpan'] the packet type
 * @param {object} [options] optional networkKey or apsKey for encryption
 * @returns {Buffer} the encoded packet
 */
export function serialize(packet, type = 'wpan', options = {}) {
  if (!Object.hasOwn(parsers, type)) {
    throw new TypeError('Unknown packet type: ' + type);
  }
  if (!packet || typeof packet !== 'object' || Array.isArray(packet) || ArrayBuffer.isView(packet)) {
    throw new TypeError('Expected a structured packet object');
  }
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('Expected serialization options');
  }
  const value = packetValue(packet);
  value[writing] = options;
  if (type === 'zep') {
    const wpan = Buffer.isBuffer(value.wpan) ? value.wpan : parsers.wpan.serialize({
      ...value.wpan, $zep: true, $captureMetadata: value.lqi_mode === 0, [writing]: options
    });
    if (value.length !== undefined && value.length !== wpan.length) {
      throw new RangeError('ZEP length differs from the WPAN size. Omit length to derive it.');
    }
    return Buffer.from(zepWpanBufferParser.serialize({ ...value, wpan, length: wpan.length }));
  }
  const parser = standaloneParsers[type] || parsers[type];
  return Buffer.from(parser.serialize(value));
}

export const packetTypes = Object.keys(parsers);
