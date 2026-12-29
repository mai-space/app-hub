import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

import 'crypto.dart';
import 'encoding.dart';

/// Öffentliche Identität eines Kontos.
class PublicIdentity {
  const PublicIdentity(this.signPk, this.encPk);
  final Uint8List signPk;
  final Uint8List encPk;

  factory PublicIdentity.fromJson(Map<String, dynamic> j) =>
      PublicIdentity(unb64u(j['sign_pk'] as String), unb64u(j['enc_pk'] as String));
  Map<String, dynamic> toJson() => {'sign_pk': b64u(signPk), 'enc_pk': b64u(encPk)};

  Future<String> fingerprint() async =>
      HubCrypto.formatFingerprint(await HubCrypto.fingerprint(signPk, encPk));

  bool sameAs(PublicIdentity o) => toHex(signPk) == toHex(o.signPk) && toHex(encPk) == toHex(o.encPk);
}

/// Identitäts-Schlüsselpaar (privat). Verlässt das Gerät nur verschlüsselt.
class Identity {
  Identity._(this.signSeed, this.sign, this.encSk, this.public);

  final Uint8List signSeed;
  final SimpleKeyPair sign;
  final Uint8List encSk;
  final PublicIdentity public;

  static Future<Identity> generate() =>
      fromSeeds(HubCrypto.randomBytes(32), HubCrypto.randomBytes(32));

  static Future<Identity> fromSeeds(List<int> signSeed, List<int> encSk) async {
    final kp = await HubCrypto.ed25519FromSeed(signSeed);
    return Identity._(Uint8List.fromList(signSeed), kp, Uint8List.fromList(encSk),
        PublicIdentity(await HubCrypto.ed25519Public(kp), await HubCrypto.x25519Public(encSk)));
  }

  /// Identitäts-Geheimnis (Protokoll § 4.6).
  Map<String, dynamic> toSecret({required String userId, required String handle, required String server}) => {
        'v': 1, 'user_id': userId, 'handle': handle, 'server': server,
        'sign_sk': b64u(signSeed), 'enc_sk': b64u(encSk),
      };

  static Future<Identity> fromSecret(Map<String, dynamic> s) =>
      fromSeeds(unb64u(s['sign_sk'] as String), unb64u(s['enc_sk'] as String));
}

/// Gespeicherter Anmeldestand einer App-Installation.
///
/// Die App legt [toJson] verschlüsselt ab (eigene verschlüsselte Datenbank
/// oder Keystore) – nie in Klartext-Einstellungen oder Sicherungen ohne
/// Verschlüsselung.
class HubAccount {
  HubAccount({
    required this.server,
    required this.app,
    required this.handle,
    required this.userId,
    required this.deviceId,
    required this.identity,
    required this.deviceSeed,
    required this.device,
    Map<String, PinnedIdentity>? pinned,
  }) : pinned = pinned ?? {};

  final String server;
  final String app;
  final String handle;
  String userId;
  String deviceId;
  final Identity identity;
  final Uint8List deviceSeed;
  final SimpleKeyPair device;

  /// Gemerkte Identitäten anderer Konten (TOFU, § 4.3).
  final Map<String, PinnedIdentity> pinned;

  static Future<HubAccount> create({
    required String server,
    required String app,
    required String handle,
    required Identity identity,
    List<int>? deviceSeed,
  }) async {
    final seed = Uint8List.fromList(deviceSeed ?? HubCrypto.randomBytes(32));
    return HubAccount(
      server: server.replaceAll(RegExp(r'/+$'), ''), app: app, handle: handle,
      userId: '', deviceId: '', identity: identity, deviceSeed: seed,
      device: await HubCrypto.ed25519FromSeed(seed),
    );
  }

  Future<Uint8List> devicePk() => HubCrypto.ed25519Public(device);

  /// Geräte-Zertifikat für Registrierung/Aufnahme (§ 4.4).
  Future<Map<String, dynamic>> deviceJson({String name = 'Android', String platform = 'android'}) async {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final pk = await devicePk();
    final cert = await HubCrypto.sign(identity.sign, HubCrypto.deviceCertMsg(pk, now, app));
    return {'pk': b64u(pk), 'name': name, 'platform': platform, 'app': app, 'issued_at': now, 'cert': b64u(cert)};
  }

  Map<String, dynamic> toJson() => {
        'v': 1, 'server': server, 'app': app, 'handle': handle, 'user_id': userId, 'device_id': deviceId,
        'identity': identity.toSecret(userId: userId, handle: handle, server: server),
        'device_seed': b64u(deviceSeed),
        'pinned': {for (final e in pinned.entries) e.key: e.value.toJson()},
      };

  static Future<HubAccount> fromJson(Map<String, dynamic> j) async {
    final seed = unb64u(j['device_seed'] as String);
    return HubAccount(
      server: j['server'] as String, app: j['app'] as String, handle: j['handle'] as String,
      userId: j['user_id'] as String, deviceId: j['device_id'] as String,
      identity: await Identity.fromSecret((j['identity'] as Map).cast<String, dynamic>()),
      deviceSeed: seed, device: await HubCrypto.ed25519FromSeed(seed),
      pinned: {
        for (final e in ((j['pinned'] as Map?) ?? {}).entries)
          e.key as String: PinnedIdentity.fromJson((e.value as Map).cast<String, dynamic>()),
      },
    );
  }

  String encode() => jsonEncode(toJson());
  static Future<HubAccount> decode(String s) => fromJson(jsonDecode(s) as Map<String, dynamic>);

  /// TOFU: merkt sich eine Identität beim ersten Kontakt; wirft bei Änderung.
  PinnedIdentity pin(String userId, PublicIdentity id, {bool verified = false}) {
    if (userId == this.userId) {
      if (!id.sameAs(identity.public)) throw IdentityChangedException(userId);
      return PinnedIdentity(id, true);
    }
    final known = pinned[userId];
    if (known == null) return pinned[userId] = PinnedIdentity(id, verified);
    if (!known.identity.sameAs(id)) throw IdentityChangedException(userId);
    if (verified && !known.verified) return pinned[userId] = PinnedIdentity(id, true);
    return known;
  }

  /// Nach ausdrücklicher Bestätigung durch den Nutzer neue Identität übernehmen.
  void acceptChangedIdentity(String userId, PublicIdentity id, {bool verified = false}) =>
      pinned[userId] = PinnedIdentity(id, verified);
}

class PinnedIdentity {
  const PinnedIdentity(this.identity, this.verified);
  final PublicIdentity identity;
  final bool verified;

  Map<String, dynamic> toJson() => {...identity.toJson(), 'verified': verified};
  factory PinnedIdentity.fromJson(Map<String, dynamic> j) =>
      PinnedIdentity(PublicIdentity.fromJson(j), j['verified'] == true);
}

/// Die Identität eines Kontos hat sich geändert – laut warnen (§ 4.3).
class IdentityChangedException implements Exception {
  IdentityChangedException(this.userId);
  final String userId;
  @override
  String toString() => 'IdentityChangedException: $userId';
}
