import 'dart:convert';
import 'dart:io';

import 'package:mai_hub_client/mai_hub_client.dart';
import 'package:test/test.dart';

// Dieselben Prüfwerte wie der Go-Server (docs/test-vectors.json).
void main() {
  final v = jsonDecode(File('../../../docs/test-vectors.json').readAsStringSync())
      as Map<String, dynamic>;
  Map<String, dynamic> m(String k) => v[k] as Map<String, dynamic>;
  List<int> hx(Map<String, dynamic> o, String k) => fromHex(o[k] as String);

  test('Identität und Sicherheitscode', () async {
    final id = m('identity');
    final kp = await HubCrypto.ed25519FromSeed(hx(id, 'sign_seed'));
    expect(toHex(await HubCrypto.ed25519Public(kp)), id['sign_pk']);
    expect(toHex(await HubCrypto.x25519Public(hx(id, 'enc_sk'))), id['enc_pk']);
    final fp = await HubCrypto.fingerprint(hx(id, 'sign_pk'), hx(id, 'enc_pk'));
    expect(toHex(fp), id['fingerprint']);
    expect(HubCrypto.formatFingerprint(fp), id['fingerprint_display']);
    expect(b64u(hx(id, 'sign_pk')), id['sign_pk_b64u']);
  });

  test('HKDF und seal_sym', () async {
    final h = m('hkdf');
    expect(toHex(await HubCrypto.hkdf(hx(h, 'ikm'), const [], h['info'] as String)), h['okm']);
    final s = m('seal_sym');
    final sealed = await HubCrypto.sealSym(hx(s, 'key'), utf8.encode(s['plaintext_utf8'] as String),
        utf8.encode(s['aad_utf8'] as String), nonce: hx(s, 'nonce'));
    expect(toHex(sealed), s['sealed']);
    final back = await HubCrypto.openSym(hx(s, 'key'), sealed, utf8.encode(s['aad_utf8'] as String));
    expect(utf8.decode(back), s['plaintext_utf8']);
  });

  test('Geräte-Zertifikat und Anmeldung', () async {
    final id = await HubCrypto.ed25519FromSeed(hx(m('identity'), 'sign_seed'));
    final d = m('device_cert');
    final dev = await HubCrypto.ed25519FromSeed(hx(d, 'device_seed'));
    expect(toHex(await HubCrypto.ed25519Public(dev)), d['device_pk']);
    final msg = HubCrypto.deviceCertMsg(hx(d, 'device_pk'), d['issued_at'] as int, d['app'] as String);
    expect(toHex(msg), d['msg']);
    expect(toHex(await HubCrypto.sign(id, msg)), d['cert']);
    final a = m('auth');
    expect(toHex(HubCrypto.authMsg(hx(a, 'challenge'))), a['msg']);
    expect(toHex(await HubCrypto.sign(dev, HubCrypto.authMsg(hx(a, 'challenge')))), a['signature']);
  });

  test('Wrap (seal_pk) und Signatur', () async {
    final w = m('wrap');
    final ctx = HubCrypto.spaceKeyContext(w['space_id'] as String, w['epoch'] as int, w['recipient_user_id'] as String);
    expect(ctx, w['context']);
    final wrapped = await HubCrypto.sealPk(hx(m('identity'), 'enc_pk'), hx(w, 'space_key'), ctx,
        ephemeralSk: hx(w, 'ephemeral_sk'), nonce: hx(w, 'nonce'));
    expect(toHex(wrapped), w['wrapped']);
    expect(toHex(HubCrypto.wrapSigMsg(ctx, wrapped)), w['sig_msg']);
    final id = await HubCrypto.ed25519FromSeed(hx(m('identity'), 'sign_seed'));
    expect(toHex(await HubCrypto.sign(id, HubCrypto.wrapSigMsg(ctx, wrapped))), w['signature']);
    expect(await HubCrypto.verify(hx(m('identity'), 'sign_pk'), HubCrypto.wrapSigMsg(ctx, wrapped), hx(w, 'signature')), isTrue);
    final key = await HubCrypto.openPk(hx(m('identity'), 'enc_sk'), wrapped, ctx);
    expect(toHex(key), w['space_key']);
  });

  test('Datensatz', () async {
    final r = m('record');
    final idKey = await HubCrypto.recordIdKey(hx(r, 'space_key_epoch1'), r['space_id'] as String);
    expect(toHex(idKey), r['record_id_key']);
    final id = await HubCrypto.recordId(idKey, r['collection'] as String, r['key'] as String);
    expect(id, r['record_id']);
    final aad = HubCrypto.recordAad(r['space_id'] as String, id, r['epoch'] as int);
    expect(utf8.decode(aad), r['aad_utf8']);
    final ct = await HubCrypto.sealSym(hx(r, 'space_key_epoch1'), utf8.encode(r['plaintext_utf8'] as String), aad, nonce: hx(r, 'nonce'));
    expect(toHex(ct), r['ciphertext']);
  });

  test('Wiederherstellung, Kopplung, HLC', () async {
    final r = m('recovery');
    expect(HubCrypto.formatRecoveryKey(hx(r, 'recovery_key')), r['display']);
    expect(toHex(HubCrypto.parseRecoveryKey((r['display'] as String).toLowerCase())), r['recovery_key']);
    final (auth, enc) = await HubCrypto.recoveryKeys(hx(r, 'recovery_key'));
    expect(toHex(await HubCrypto.ed25519Public(auth)), r['auth_pk']);
    expect(toHex(enc), r['enc_key']);
    final l = m('link');
    expect(toHex(await HubCrypto.linkKey(hx(l, 'link_secret'))), l['key']);
    final clock = Hlc();
    for (final s in (m('hlc')['steps'] as List).cast<Map<String, dynamic>>()) {
      if (s['op'] == 'next') {
        expect(clock.next(s['now_ms'] as int), s['result']);
      } else {
        clock.observe(s['remote'] as int);
      }
    }
  });
}
