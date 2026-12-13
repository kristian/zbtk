# Changelog

This file documents all *major & minor* releases. For revisions, please consult the [commit history](https://github.com/kristian/zbtk/commits/main).

## [3.2] - 2026-11-29

- Add `zbtk/serialize` and `zbtk serialize` to build binary packets from JavaScript objects or packet JSON. Construct a packet from scratch, edit parsed fields, or pipe `zbtk parse` into `zbtk serialize` for a byte-exact round trip of supported captures.
- Correct the bit order of WPAN and ZigBee beacon fields. Decode node descriptor frequency flags, the 16-bit incoming transfer size and the server mask at their wire offsets. Applications reading these fields can see different values. ZCL Discover Attributes Response now exposes `discovery_complete`.
- Retain reserved bits, unparsed payload suffixes and noncanonical attribute encodings where needed to reconstruct the wire data. Packet JSON preserves BigInt values, non-finite numbers and negative zero using tagged values. Objects saved by earlier versions may require additional fields for byte-exact serialization.
- Derive the ZEP length and WPAN frame check sequence where applicable. Rebuild encrypted payloads and their MICs with the appropriate keys, or preserve explicitly supplied ciphertext and MIC bytes.
- Share packet definitions internally between parsing and serialization using the published [`binary-parser-codec`](https://github.com/kristian/binary-parser-codec) library.
- Add `compareHex` to `zbtk/utils` (3.2.3), to compare hex strings and Buffers by their bytes, regardless of case and prefix. `fromHex` takes the prefix to remove as an optional second argument, as `toHex` does.

## [3.1] - 2026-11-24

`cap.js` now accepts a function in `out.mqtt.topic` to choose the MQTT topic for each message using its capture context. Returning a falsy value skips the MQTT publish.

## [3.0] - 2026-11-22

### Breaking changes

- ZBTK now requires Node.js 22.12 or later.
- `cluster.attrs` now maps IDs to `{ id, name, type, encode, decode }` objects. Use `cluster.attr(id)` for the full entry or `cluster.get(id)` for its name. Unmapped attribute IDs return `undefined`.
- ZCL attribute decoding now follows the wire data types. For example, the invalid Boolean marker `0xff` decodes to `null`. `cap.js` skips attribute records with a failed read status.

### Added and fixed

- Verify and expand cluster and attribute mappings against the ZCL specification and zigbee-herdsman. Add wire codecs to each mapped attribute.
- Add `types.data` to `type.js` and `zbtk type --data-type` to look up data types and decode attribute value bytes.
- Switch `parse.js` back to upstream `binary-parser` 3.0.0. Use the parser context for decrypted payloads and fix a bounds error on Configure Reporting timeout records.
- Add ZCL Discover Commands Received Response to `parse.js`

## [2.10] - 2026-09-15

`cap.js` tool now exports the `addressTable` as a named export.

## [2.9] - 2026-09-15

Major bump to dependencies. Bump Yarn.

## [2.8] - 2026-09-01

Add `ZBTK_PARSE_FILTER_DST_PAN` environment variable to filter out packets that are not addressed to the given network id (PAN / Personal Area Network ID). This is useful when capturing packets from a ZigBee network, as it will filter out packets from other networks that are in range, e.g. from conflicting ZigBee networks. The PAN ID is a 2-byte value, e.g. `0x1a2b` or `1a2b`.

Add "generate" action to `ic.js` tool to generate a random Install Code with a valid CRC checksum.

## [2.7] - 2026-08-30

Add `retain` to MQTT options in `cap.js` tool, allowing users to specify whether MQTT messages should be retained. Defaults to `false`.

## [2.6] - 2026-08-03

**Behavioral Change:** Only publish "safe" EUI to address table in `cap.js` by default. Add `ZBTK_CAP_POPULATE_UNSAFE_EUI` environment variable to populate the address table with any EUI received (so the "old" behavior). Note that this was added in order to prevent addresses from different / overlapping networks to be published in the same address table, which might lead to unexpected behavior.

## [2.5] - 2026-07-01

**Breaking Change:** Raise minimum required Node.js version to 22. Bump dependencies.

## [2.1] - 2025-11-23

Check IEEE 802.15.4 Low-Rate Wireless PAN (WPAN) FCS for packets that are not in a ZigBee Encapsulation Protocol wrapper.

## [2.0] - 2025-11-23

**Breaking Change:** Drop support for Node.js 18. Minimum Node.js version is 20 now.

**Breaking Change:** Remove `cap` binary + dependency. The `cap.js` tool no longer relies on capturing own data via a network interface, but instead handles any (P)CAP data piped into standard input (stdin), or a PCAP file. This enables `cap.js` to work with any kind of device using external utilities, capturing data into PCAP, such as `tcpdump` for network adapters, like the Ubisys capture stick, `whsniff` for CC2531 dongles, or `ember-sniff` for EmberZNet and HUSBZB-1 adapters, like the SMLIGHT SLZB-06M dongle. All devices have been tested and added to the [tested capture devices list](docs/tested-capture-devices.md). To reflect this change in the API the `cap.js` `open(...)` function has been renamed to `process(...)` instead.

The ZigBee Encapsulation Protocol (ZEP) is no longer the default protocol for `parse.js` and `type.js` but IEEE 802.15.4 Low-Rate Wireless PAN (WPAN) packets are, as some devices capture data not as ZEP but WPAN, so "WPAN" became the default that also `cap.js` deals with. A new option `unwrapLayers` has been added to `cap.js`, so any streamed in packet can be unwrapped to the underlying WPAN to parse.

Fix issue in `parse.js` parsing WPAN packets without a ZEP wrapper. Bump dependencies.

## [1.3] - 2025-02-28

Add `bufferFormat` option to `cap.js` tool.

## [1.2] - 2025-02-18

Switch from `process.stdout` to `console.log` for better readability on Unix-based operating systems.

## [1.1] - 2025-02-17

Fixed events in `cap.js` tool, renamed `raw_packet` event to `data`.

## [1.0] - 2025-02-16

### Initial Release

Tools included:

- `cap.js` Packet capture
- `cluster.js` Cluster and attribute information
- `crypto.js` Encrypt / decrypt packets
- `format.js` Format EUI / Install Code / ...
- `crc.js` Hash / Checksum Calculation
- `ic.js` Install Code helpers, checksum, etc.
- `parse.js` Packet parser (preparation for encode)
- `type.js` Determine type of packet
