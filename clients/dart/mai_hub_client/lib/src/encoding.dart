import 'dart:convert';
import 'dart:typed_data';

/// base64url ohne Auffüllung (Protokoll § 3).
String b64u(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

/// Dekodiert base64url mit oder ohne Auffüllung.
Uint8List unb64u(String s) {
  final t = s.replaceAll('=', '');
  return base64Url.decode(t.padRight((t.length + 3) ~/ 4 * 4, '='));
}

/// Hex für Prüfwerte und Fehlersuche.
String toHex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Uint8List fromHex(String s) => Uint8List.fromList([
      for (var i = 0; i < s.length; i += 2)
        int.parse(s.substring(i, i + 2), radix: 16),
    ]);

const _b32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/// Base32 (RFC 4648) ohne Auffüllung.
String base32(List<int> data) {
  final out = StringBuffer();
  var buffer = 0, bits = 0;
  for (final b in data) {
    buffer = (buffer << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out.write(_b32[(buffer >> (bits - 5)) & 31]);
      bits -= 5;
    }
  }
  if (bits > 0) out.write(_b32[(buffer << (5 - bits)) & 31]);
  return out.toString();
}

Uint8List unbase32(String s) {
  final out = <int>[];
  var buffer = 0, bits = 0;
  for (final ch in s.toUpperCase().split('')) {
    final v = _b32.indexOf(ch);
    if (v < 0) throw const FormatException('kein Base32');
    buffer = (buffer << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.add((buffer >> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Uint8List.fromList(out);
}

/// Base32 in Vierergruppen ("ABCD EFGH …") für Sicherheitscodes.
String groups4(String s) => [
      for (var i = 0; i < s.length; i += 4)
        s.substring(i, i + 4 > s.length ? s.length : i + 4),
    ].join(' ');

Uint8List concat(List<List<int>> parts) =>
    Uint8List.fromList([for (final p in parts) ...p]);

Uint8List utf8Bytes(String s) => Uint8List.fromList(utf8.encode(s));

Uint8List u64be(int v) {
  final b = ByteData(8)..setUint64(0, v);
  return b.buffer.asUint8List();
}
