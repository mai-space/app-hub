import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'encoding.dart';

/// Kryptosuite `mai-hub-1` (docs/PROTOCOL.md § 4).
///
/// Für schnellere Ausführung auf Geräten kann die App vorher
/// `FlutterCryptography.enable()` (Paket cryptography_flutter) aufrufen.
class HubCrypto {
  HubCrypto._();

  static const suite = 'mai-hub-1';
  static final _aes = AesGcm.with256bits(nonceLength: 12);
  static final _ed = Ed25519();
  static final _x = X25519();
  static final _rnd = Random.secure();

  static Uint8List randomBytes(int n) =>
      Uint8List.fromList(List.generate(n, (_) => _rnd.nextInt(256)));

  /// HKDF-SHA256.
  static Future<Uint8List> hkdf(List<int> ikm, List<int> salt, String info,
      [int length = 32]) async {
    final k = await Hkdf(hmac: Hmac.sha256(), outputLength: length).deriveKey(
      secretKey: SecretKey(ikm),
      nonce: salt,
      info: utf8Bytes(info),
    );
    return Uint8List.fromList(await k.extractBytes());
  }

  /// nonce(12) ‖ AES-256-GCM(key, nonce, pt, aad) inkl. Tag (§ 4.1).
  static Future<Uint8List> sealSym(List<int> key, List<int> plaintext,
      List<int> aad, {List<int>? nonce}) async {
    final box = await _aes.encrypt(plaintext,
        secretKey: SecretKey(key), nonce: nonce ?? randomBytes(12), aad: aad);
    return concat([box.nonce, box.cipherText, box.mac.bytes]);
  }

  static Future<Uint8List> openSym(
      List<int> key, List<int> sealed, List<int> aad) async {
    if (sealed.length < 28) throw const HubCryptoException('zu kurz');
    final box = SecretBox(sealed.sublist(12, sealed.length - 16),
        nonce: sealed.sublist(0, 12), mac: Mac(sealed.sublist(sealed.length - 16)));
    try {
      return Uint8List.fromList(
          await _aes.decrypt(box, secretKey: SecretKey(key), aad: aad));
    } on SecretBoxAuthenticationError {
      throw const HubCryptoException('entschlüsseln fehlgeschlagen');
    }
  }

  static Future<Uint8List> _x25519(List<int> sk, List<int> pk) async {
    final kp = await _x.newKeyPairFromSeed(sk);
    final s = await _x.sharedSecretKey(
        keyPair: kp, remotePublicKey: SimplePublicKey(pk, type: KeyPairType.x25519));
    final bytes = Uint8List.fromList(await s.extractBytes());
    if (bytes.every((b) => b == 0)) {
      throw const HubCryptoException('ungültiger öffentlicher Schlüssel');
    }
    return bytes;
  }

  /// Öffentlicher X25519-Schlüssel zu einem privaten.
  static Future<Uint8List> x25519Public(List<int> sk) async {
    final kp = await _x.newKeyPairFromSeed(sk);
    return Uint8List.fromList((await kp.extractPublicKey()).bytes);
  }

  /// Verpacken für einen öffentlichen Schlüssel (§ 4.2).
  static Future<Uint8List> sealPk(
      List<int> recipientPk, List<int> plaintext, String context,
      {List<int>? ephemeralSk, List<int>? nonce}) async {
    final esk = ephemeralSk ?? randomBytes(32);
    final epk = await x25519Public(esk);
    final shared = await _x25519(esk, recipientPk);
    final key = await hkdf(shared, concat([epk, recipientPk]), 'mai-hub-1/seal|$context');
    return concat([epk, await sealSym(key, plaintext, utf8Bytes(context), nonce: nonce)]);
  }

  static Future<Uint8List> openPk(
      List<int> recipientSk, List<int> sealed, String context) async {
    if (sealed.length < 60) throw const HubCryptoException('zu kurz');
    final epk = sealed.sublist(0, 32);
    final pk = await x25519Public(recipientSk);
    final shared = await _x25519(recipientSk, epk);
    final key = await hkdf(shared, concat([epk, pk]), 'mai-hub-1/seal|$context');
    return openSym(key, sealed.sublist(32), utf8Bytes(context));
  }

  /// Ed25519-Schlüsselpaar aus 32-Byte-Seed.
  static Future<SimpleKeyPair> ed25519FromSeed(List<int> seed) =>
      _ed.newKeyPairFromSeed(seed);

  static Future<Uint8List> ed25519Public(SimpleKeyPair kp) async =>
      Uint8List.fromList((await kp.extractPublicKey()).bytes);

  static Future<Uint8List> sign(SimpleKeyPair kp, List<int> msg) async =>
      Uint8List.fromList((await _ed.sign(msg, keyPair: kp)).bytes);

  static Future<bool> verify(List<int> pk, List<int> msg, List<int> sig) {
    if (pk.length != 32 || sig.length != 64) return Future.value(false);
    return _ed.verify(msg,
        signature: Signature(sig, publicKey: SimplePublicKey(pk, type: KeyPairType.ed25519)));
  }

  static Future<Uint8List> sha256(List<int> data) async =>
      Uint8List.fromList((await Sha256().hash(data)).bytes);

  /// 20 Byte Sicherheitscode (§ 4.3).
  static Future<Uint8List> fingerprint(List<int> signPk, List<int> encPk) async =>
      (await sha256(concat([utf8Bytes('mai-hub-1/fingerprint'), signPk, encPk])))
          .sublist(0, 20);

  static String formatFingerprint(List<int> fp) => groups4(base32(fp));

  static Uint8List deviceCertMsg(List<int> devicePk, int issuedAt, String app) =>
      concat([utf8Bytes('mai-hub-1/device-cert'), [0], devicePk, u64be(issuedAt), utf8Bytes(app)]);

  static Uint8List authMsg(List<int> challenge) =>
      concat([utf8Bytes('mai-hub-1/auth'), [0], challenge]);

  static Uint8List recoveryMsg(List<int> challenge) =>
      concat([utf8Bytes('mai-hub-1/recovery'), [0], challenge]);

  static String spaceKeyContext(String spaceId, int epoch, String recipient) =>
      'mai-hub-1/space-key|$spaceId|$epoch|$recipient';

  static Uint8List wrapSigMsg(String context, List<int> wrapped) =>
      concat([utf8Bytes('mai-hub-1/wrap'), [0], utf8Bytes(context), [0], wrapped]);

  static Future<Uint8List> recordIdKey(List<int> spaceKeyEpoch1, String spaceId) =>
      hkdf(spaceKeyEpoch1, const [], 'mai-hub-1/record-id|$spaceId');

  /// Undurchsichtige, deterministische Datensatz-ID (§ 10.2).
  static Future<String> recordId(List<int> idKey, String collection, String key) async {
    final mac = await Hmac.sha256()
        .calculateMac(utf8Bytes('$collection/$key'), secretKey: SecretKey(idKey));
    return b64u(mac.bytes.sublist(0, 16));
  }

  static Uint8List recordAad(String spaceId, String recordId, int epoch) =>
      utf8Bytes('mai-hub-1/record|$spaceId|$recordId|$epoch');

  static Uint8List blobAad(String spaceId, String blobId) =>
      utf8Bytes('mai-hub-1/blob|$spaceId|$blobId');

  static Uint8List metaAad(String spaceId) => utf8Bytes('mai-hub-1/meta|$spaceId');

  /// Wiederherstellungsschlüssel → (Anmelde-Paar, Verschlüsselungsschlüssel) (§ 4.5).
  static Future<(SimpleKeyPair, Uint8List)> recoveryKeys(List<int> rk) async {
    final seed = await hkdf(rk, const [], 'mai-hub-1/recovery-auth');
    final enc = await hkdf(rk, const [], 'mai-hub-1/recovery-enc');
    return (await ed25519FromSeed(seed), enc);
  }

  static String formatRecoveryKey(List<int> rk) => groups4(base32(rk));

  static Uint8List parseRecoveryKey(String s) {
    final b = unbase32(s.replaceAll(RegExp(r'[\s-]'), ''));
    if (b.length != 32) throw const HubCryptoException('ungültiger Wiederherstellungsschlüssel');
    return b;
  }

  static Future<Uint8List> linkKey(List<int> secret) =>
      hkdf(secret, const [], 'mai-hub-1/link');
}

/// Hybride Uhr (§ 10.3): (unix_millis << 16) | Zähler.
class Hlc {
  Hlc([this._last = 0]);
  int _last;
  int get last => _last;

  int next([int? nowMillis]) {
    final now = (nowMillis ?? DateTime.now().millisecondsSinceEpoch) << 16;
    _last = max(_last + 1, now);
    return _last;
  }

  void observe(int remote) => _last = max(_last, remote);
}

class HubCryptoException implements Exception {
  const HubCryptoException(this.message);
  final String message;
  @override
  String toString() => 'HubCryptoException: $message';
}
