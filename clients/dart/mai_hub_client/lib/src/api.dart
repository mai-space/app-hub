import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'account.dart';
import 'crypto.dart';
import 'encoding.dart';
import 'links.dart';

/// Fehlerantwort des Servers (§ 3).
class HubApiException implements Exception {
  HubApiException(this.status, this.code, this.message, [this.extra = const {}]);
  final int status;
  final String code;
  final String message;
  final Map<String, dynamic> extra;

  bool get isStaleEpoch => status == 409 && message.startsWith('stale_epoch');
  @override
  String toString() => 'HubApiException($status $code: $message)';
}

/// HTTP-Zugang zum Hub für ein Gerät. Meldet sich bei Bedarf selbst an.
class HubApi {
  HubApi(this.account, {http.Client? client, this.aiTimeout = const Duration(minutes: 10)})
      : _http = client ?? http.Client();

  final HubAccount account;
  final http.Client _http;
  final Duration aiTimeout;
  String? _token;

  String get server => account.server;

  // --- ohne Anmeldung ---

  static Future<Map<String, dynamic>> info(String server, {http.Client? client}) async =>
      (await _raw(client ?? http.Client(), 'GET', '$server/v1/info')) as Map<String, dynamic>;

  /// Neues Konto anlegen (§ 6.2). Liefert die Registrierungsantwort.
  static Future<Map<String, dynamic>> register(HubAccount acc,
      {String? setupCode, String? inviteCode, String deviceName = 'Android', http.Client? client}) async {
    final api = HubApi(acc, client: client);
    final out = await api._call('POST', '/v1/accounts', body: {
      'handle': acc.handle,
      'identity': acc.identity.public.toJson(),
      'device': await acc.deviceJson(name: deviceName),
      if (setupCode != null) 'setup_code': setupCode,
      if (inviteCode != null) 'invite_code': inviteCode,
    }, auth: false) as Map<String, dynamic>;
    acc.userId = out['user_id'] as String;
    acc.deviceId = out['device_id'] as String;
    return out;
  }

  /// Gerät in ein bestehendes Konto aufnehmen (§ 6.4).
  static Future<void> enroll(HubAccount acc, {String deviceName = 'Android', http.Client? client}) async {
    final out = await HubApi(acc, client: client)._call('POST', '/v1/devices/enroll',
        body: {'user_id': acc.userId, 'device': await acc.deviceJson(name: deviceName)}, auth: false) as Map<String, dynamic>;
    acc.deviceId = out['device_id'] as String;
  }

  /// Kopplungs-Link einlösen → Identitäts-Geheimnis (§ 6.5).
  static Future<Map<String, dynamic>> fetchLink(DeviceLink link, {http.Client? client}) async {
    final out = await _raw(client ?? http.Client(), 'GET', '${link.server}/v1/links/${link.linkId}') as Map<String, dynamic>;
    final key = await HubCrypto.linkKey(unb64u(link.secret));
    final pt = await HubCrypto.openSym(key, unb64u(out['bundle'] as String), utf8Bytes('mai-hub-1/link'));
    return jsonDecode(utf8.decode(pt)) as Map<String, dynamic>;
  }

  /// Wiederherstellung mit dem Wiederherstellungsschlüssel (§ 6.6) → Identitäts-Geheimnis.
  static Future<Map<String, dynamic>> recover(String server, String handle, String recoveryKey, {http.Client? client}) async {
    final c = client ?? http.Client();
    final (auth, enc) = await HubCrypto.recoveryKeys(HubCrypto.parseRecoveryKey(recoveryKey));
    final ch = await _raw(c, 'POST', '$server/v1/recovery/challenge', body: {'handle': handle}) as Map<String, dynamic>;
    final raw = unb64u(ch['challenge'] as String);
    final out = await _raw(c, 'POST', '$server/v1/recovery/fetch', body: {
      'handle': handle, 'challenge': ch['challenge'],
      'signature': b64u(await HubCrypto.sign(auth, HubCrypto.recoveryMsg(raw))),
    }) as Map<String, dynamic>;
    final uid = out['user_id'] as String;
    final pt = await HubCrypto.openSym(enc, unb64u(out['bundle'] as String), utf8Bytes('mai-hub-1/recovery|$uid'));
    return jsonDecode(utf8.decode(pt)) as Map<String, dynamic>;
  }

  // --- Anmeldung ---

  Future<void> login() async {
    final pk = b64u(await account.devicePk());
    final ch = await _call('POST', '/v1/auth/challenge', body: {'device_pk': pk}, auth: false) as Map<String, dynamic>;
    final sig = await HubCrypto.sign(account.device, HubCrypto.authMsg(unb64u(ch['challenge'] as String)));
    final out = await _call('POST', '/v1/auth/token',
        body: {'device_pk': pk, 'challenge': ch['challenge'], 'signature': b64u(sig)}, auth: false) as Map<String, dynamic>;
    _token = out['token'] as String;
  }

  // --- Konto ---

  Future<Map<String, dynamic>> me() async => await _call('GET', '/v1/account') as Map<String, dynamic>;

  /// Wiederherstellungsschlüssel erzeugen und hinterlegen; liefert die Anzeigeform.
  Future<String> setupRecovery() async {
    final rk = HubCrypto.randomBytes(32);
    final (auth, enc) = await HubCrypto.recoveryKeys(rk);
    final secret = utf8Bytes(jsonEncode(account.identity.toSecret(userId: account.userId, handle: account.handle, server: server)));
    final bundle = await HubCrypto.sealSym(enc, secret, utf8Bytes('mai-hub-1/recovery|${account.userId}'));
    await _call('PUT', '/v1/account/recovery', body: {'auth_pk': b64u(await HubCrypto.ed25519Public(auth)), 'bundle': b64u(bundle)});
    return HubCrypto.formatRecoveryKey(rk);
  }

  /// Kopplungs-Link für ein weiteres Gerät oder eine andere Mai-App (§ 6.5).
  Future<DeviceLink> createDeviceLink() async {
    final secret = HubCrypto.randomBytes(32);
    final pt = utf8Bytes(jsonEncode(account.identity.toSecret(userId: account.userId, handle: account.handle, server: server)));
    final bundle = await HubCrypto.sealSym(await HubCrypto.linkKey(secret), pt, utf8Bytes('mai-hub-1/link'));
    final out = await _call('POST', '/v1/links', body: {'bundle': b64u(bundle)}) as Map<String, dynamic>;
    return DeviceLink(server: server, linkId: out['link_id'] as String, secret: b64u(secret));
  }

  Future<PublicIdentity> userIdentity(String userId) async {
    final out = await _call('GET', '/v1/users/$userId') as Map<String, dynamic>;
    return PublicIdentity.fromJson((out['identity'] as Map).cast<String, dynamic>());
  }

  // --- Familien ---

  Future<List<Map<String, dynamic>>> families() async =>
      ((await _call('GET', '/v1/families') as Map)['families'] as List).cast<Map<String, dynamic>>();

  Future<Map<String, dynamic>> createFamily() async => await _call('POST', '/v1/families', body: {}) as Map<String, dynamic>;

  /// Einladung erzeugen; [familyName] steht nur im Link, nicht auf dem Server.
  Future<InviteLink> createInvite(String familyId, {String role = 'member', int maxUses = 1, int ttlHours = 72, String familyName = ''}) async {
    final out = await _call('POST', '/v1/families/$familyId/invites',
        body: {'role': role, 'max_uses': maxUses, 'ttl_hours': ttlHours}) as Map<String, dynamic>;
    return InviteLink(server: server, code: out['code'] as String,
        fingerprint: (await account.identity.public.fingerprint()).replaceAll(' ', ''), familyName: familyName);
  }

  Future<Map<String, dynamic>> acceptInvite(String code) async =>
      await _call('POST', '/v1/invites/accept', body: {'code': code}) as Map<String, dynamic>;

  Future<void> removeMember(String familyId, String userId) => _call('DELETE', '/v1/families/$familyId/members/$userId');

  Future<Map<String, dynamic>> setFamilySettings(String familyId, {required List<String> aiApps}) async =>
      await _call('PUT', '/v1/families/$familyId/settings', body: {'ai_apps': aiApps}) as Map<String, dynamic>;

  // --- Spaces ---

  Future<List<Map<String, dynamic>>> spaces({String? app}) async =>
      ((await _call('GET', '/v1/spaces${app == null ? '' : '?app=$app'}') as Map)['spaces'] as List).cast<Map<String, dynamic>>();

  Future<Map<String, dynamic>> space(String id) async => await _call('GET', '/v1/spaces/$id') as Map<String, dynamic>;

  Future<Map<String, dynamic>> createSpace(Map<String, dynamic> body) async =>
      await _call('POST', '/v1/spaces', body: body) as Map<String, dynamic>;

  /// Meta eines Space setzen (seal_sym, aad = "mai-hub-1/meta|" ‖ space_id, § 7.3).
  Future<Map<String, dynamic>> setSpaceMeta(String spaceId, String metaB64u) async =>
      await _call('PATCH', '/v1/spaces/$spaceId', body: {'meta': metaB64u}) as Map<String, dynamic>;

  /// Geteilter Space: Mitglied hinzufügen (nur Ersteller, § 7.3).
  Future<Map<String, dynamic>> addSpaceMember(String spaceId, String userId) async =>
      await _call('POST', '/v1/spaces/$spaceId/members', body: {'user_id': userId}) as Map<String, dynamic>;

  /// Geteilter Space: Mitglied entfernen (danach rotiert der nächste Client).
  Future<void> removeSpaceMember(String spaceId, String userId) =>
      _call('DELETE', '/v1/spaces/$spaceId/members/$userId');

  Future<List<Map<String, dynamic>>> wraps(String spaceId) async =>
      ((await _call('GET', '/v1/spaces/$spaceId/keys') as Map)['wraps'] as List).cast<Map<String, dynamic>>();

  Future<Map<String, dynamic>> addWraps(String spaceId, List<Map<String, dynamic>> wraps) async =>
      await _call('POST', '/v1/spaces/$spaceId/keys', body: {'wraps': wraps}) as Map<String, dynamic>;

  Future<Map<String, dynamic>> rotate(String spaceId, int epoch, List<Map<String, dynamic>> wraps) async =>
      await _call('POST', '/v1/spaces/$spaceId/rotate', body: {'epoch': epoch, 'wraps': wraps}) as Map<String, dynamic>;

  Future<Map<String, dynamic>> push(String spaceId, List<Map<String, dynamic>> changes) async =>
      await _call('POST', '/v1/spaces/$spaceId/push', body: {'changes': changes}) as Map<String, dynamic>;

  Future<Map<String, dynamic>> changes(String spaceId, int since, {int limit = 500}) async =>
      await _call('GET', '/v1/spaces/$spaceId/changes?since=$since&limit=$limit') as Map<String, dynamic>;

  Future<void> putBlob(String spaceId, String blobId, Uint8List sealed) =>
      _call('PUT', '/v1/spaces/$spaceId/blobs/$blobId', bytes: sealed);

  Future<Uint8List> getBlob(String spaceId, String blobId) async =>
      await _call('GET', '/v1/spaces/$spaceId/blobs/$blobId', wantBytes: true) as Uint8List;

  // --- KI (§ 11) ---

  Future<Map<String, dynamic>> aiInfo() async => await _call('GET', '/v1/ai') as Map<String, dynamic>;

  /// Chat mit dem Familienmodell. [format] = JSON-Schema für strukturierte Antworten.
  Future<String> aiChat(List<Map<String, dynamic>> messages,
      {Map<String, dynamic>? format, String? familyId, String? model, double? temperature, int? maxTokens}) async {
    final out = await _call('POST', '/v1/ai/chat', body: {
      'app': account.app, 'messages': messages,
      if (format != null) 'format': format,
      if (familyId != null) 'family_id': familyId,
      if (model != null) 'model': model,
      'options': {if (temperature != null) 'temperature': temperature, if (maxTokens != null) 'max_tokens': maxTokens},
    }, timeout: aiTimeout) as Map<String, dynamic>;
    return (out['message'] as Map)['content'] as String;
  }

  // --- Transport ---

  Future<Object?> _call(String method, String path,
      {Object? body, Uint8List? bytes, bool auth = true, bool wantBytes = false, Duration? timeout}) async {
    if (auth && _token == null) await login();
    try {
      return await _raw(_http, method, '$server$path', body: body, bytes: bytes, token: auth ? _token : null, wantBytes: wantBytes, timeout: timeout);
    } on HubApiException catch (e) {
      if (!auth || e.status != 401) rethrow;
      await login(); // Token abgelaufen: still neu anmelden.
      return _raw(_http, method, '$server$path', body: body, bytes: bytes, token: _token, wantBytes: wantBytes, timeout: timeout);
    }
  }

  static Future<Object?> _raw(http.Client c, String method, String url,
      {Object? body, Uint8List? bytes, String? token, bool wantBytes = false, Duration? timeout}) async {
    final req = http.Request(method, Uri.parse(url));
    if (token != null) req.headers['Authorization'] = 'Bearer $token';
    if (body != null) {
      req.headers['Content-Type'] = 'application/json';
      req.body = jsonEncode(body);
    } else if (bytes != null) {
      req.headers['Content-Type'] = 'application/octet-stream';
      req.bodyBytes = bytes;
    }
    final streamed = await c.send(req).timeout(timeout ?? const Duration(seconds: 60));
    final resp = await http.Response.fromStream(streamed);
    if (resp.statusCode >= 300) {
      Map<String, dynamic> e = {};
      try {
        e = ((jsonDecode(resp.body) as Map)['error'] as Map).cast<String, dynamic>();
      } catch (_) {}
      throw HubApiException(resp.statusCode, e['code'] as String? ?? 'error', e['message'] as String? ?? resp.reasonPhrase ?? '', e);
    }
    if (wantBytes) return resp.bodyBytes;
    if (resp.body.isEmpty) return null;
    return jsonDecode(resp.body);
  }
}
