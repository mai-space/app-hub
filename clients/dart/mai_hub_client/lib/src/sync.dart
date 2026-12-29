import 'dart:convert';
import 'dart:typed_data';

import 'account.dart';
import 'api.dart';
import 'crypto.dart';
import 'encoding.dart';

/// Lokaler Datensatz, der hochgeladen werden soll.
class LocalRecord {
  const LocalRecord({
    required this.collection,
    required this.key,
    required this.hlc,
    required this.baseRev,
    this.deleted = false,
    this.data = const {},
  });

  final String collection;
  final String key;
  final int hlc;

  /// Zuletzt vom Server bekannte Revision dieser Zeile (0 = nie hochgeladen).
  final int baseRev;
  final bool deleted;
  final Map<String, dynamic> data;
}

/// Entschlüsselter Datensatz vom Server.
class RemoteRecord {
  const RemoteRecord({
    required this.collection,
    required this.key,
    required this.hlc,
    required this.node,
    required this.by,
    required this.deleted,
    required this.data,
    required this.rev,
  });

  final String collection;
  final String key;
  final int hlc;
  final String node;
  final String by;
  final bool deleted;
  final Map<String, dynamic> data;
  final int rev;
}

/// Stand einer lokalen Zeile für das Zusammenführen.
class LocalVersion {
  const LocalVersion(this.hlc, this.node);
  final int hlc;
  final String node;
}

/// Brücke zwischen [HubSync] und der lokalen Datenbank der App.
abstract interface class HubSyncAdapter {
  /// Gespeicherter Abhol-Stand (`since`) je Space; 0 am Anfang.
  Future<int> cursor(String spaceId);
  Future<void> saveCursor(String spaceId, int cursor);

  /// Alle lokalen, noch nicht hochgeladenen Änderungen dieses Space.
  Future<List<LocalRecord>> pending(String spaceId);

  /// hlc/node der lokalen Zeile oder null, wenn es sie nicht gibt.
  Future<LocalVersion?> localVersion(String spaceId, String collection, String key);

  /// Fremden Stand übernehmen. Immer `rev` als neue Basis merken; nur bei
  /// [apply] den Inhalt überschreiben (bzw. löschen) und die Zeile als nicht
  /// mehr ausstehend markieren.
  Future<void> applyRemote(String spaceId, RemoteRecord r, {required bool apply});

  /// Upload bestätigt. Nur als erledigt markieren, wenn die Zeile seitdem
  /// nicht erneut geändert wurde (lokales hlc == [hlc]).
  Future<void> markPushed(String spaceId, String collection, String key, int rev, int hlc);
}

/// Schlüssel eines Space (alle Epochen).
class SpaceKeys {
  SpaceKeys(this.spaceId, this.keys, this.idKey);
  final String spaceId;
  final Map<int, Uint8List> keys;
  final Uint8List idKey;
  int get epoch => keys.keys.reduce((a, b) => a > b ? a : b);
}

class SyncResult {
  int pulled = 0, applied = 0, pushed = 0, conflicts = 0;
  @override
  String toString() => 'SyncResult(pulled: $pulled, applied: $applied, pushed: $pushed, conflicts: $conflicts)';
}

/// Sync-Ablauf für eine App (§ 10.7): Spaces finden/anlegen, Schlüssel
/// verwalten, abholen, zusammenführen, hochladen.
class HubSync {
  HubSync(this.api, this.adapter, {Hlc? clock}) : clock = clock ?? Hlc();

  final HubApi api;
  final HubSyncAdapter adapter;

  /// Gemeinsame Uhr der App – `clock.last` mit den Daten speichern.
  final Hlc clock;
  final _keys = <String, SpaceKeys>{};

  HubAccount get account => api.account;

  /// Zeitstempel für eine lokale Änderung.
  int stamp() => clock.next();

  /// Gewinnt der fremde Stand? Größeres hlc, bei Gleichstand größeres node (§ 10.4).
  static bool remoteWins(RemoteRecord r, LocalVersion? local) {
    if (local == null) return true;
    if (r.hlc != local.hlc) return r.hlc > local.hlc;
    return r.node.compareTo(local.node) > 0;
  }

  /// Persönlichen oder Familien-Space dieser App finden oder anlegen.
  Future<Map<String, dynamic>> ensureSpace({required String kind, String? familyId, String? app}) async {
    final a = app ?? account.app;
    for (final s in await api.spaces(app: a)) {
      if (s['kind'] == kind && (kind != 'family' || s['family_id'] == familyId)) return s;
    }
    final id = 'spc_${toHex(HubCrypto.randomBytes(16))}';
    final key = HubCrypto.randomBytes(32);
    final wrap = await _wrap(id, 1, key, account.userId, account.identity.public.encPk);
    try {
      final s = await api.createSpace({
        'space_id': id, 'app': a, 'kind': kind, if (familyId != null) 'family_id': familyId, 'wraps': [wrap],
      });
      _keys[id] = SpaceKeys(id, {1: key}, await HubCrypto.recordIdKey(key, id));
      return s;
    } on HubApiException catch (e) {
      final existing = e.extra['existing_space_id'];
      if (e.status == 409 && existing is String) return api.space(existing);
      rethrow;
    }
  }

  /// Geteilten Space anlegen (§ 7.3), z. B. die Akte eines Kindes für beide
  /// Eltern. Wraps gehen sofort an alle [members], deren Identität sich
  /// holen lässt; fehlende ergänzt später [maintain]. [meta] wird mit dem
  /// Schlüssel der Epoche 1 verschlüsselt (aad `mai-hub-1/meta|<space>`).
  Future<Map<String, dynamic>> createSharedSpace({
    String? familyId,
    List<String> members = const [],
    Map<String, dynamic>? meta,
    String? app,
  }) async {
    final a = app ?? account.app;
    final id = 'spc_${toHex(HubCrypto.randomBytes(16))}';
    final key = HubCrypto.randomBytes(32);
    final wraps = [await _wrap(id, 1, key, account.userId, account.identity.public.encPk)];
    final others = [for (final m in members) if (m != account.userId) m];
    for (final m in others) {
      try {
        wraps.add(await _wrap(id, 1, key, m, (await identityOf(m)).encPk));
      } on IdentityChangedException {
        // erst nach Bestätigung durch den Nutzer
      }
    }
    final s = await api.createSpace({
      'space_id': id, 'app': a, 'kind': 'shared', if (familyId != null) 'family_id': familyId,
      'members': others, 'wraps': wraps,
      if (meta != null) 'meta': b64u(await HubCrypto.sealSym(key, utf8Bytes(jsonEncode(meta)), HubCrypto.metaAad(id))),
    });
    _keys[id] = SpaceKeys(id, {1: key}, await HubCrypto.recordIdKey(key, id));
    return s;
  }

  /// Meta eines Space entschlüsseln (Schlüssel der Epoche 1); null ohne Meta.
  Future<Map<String, dynamic>?> openMeta(Map<String, dynamic> space) async {
    final raw = space['meta'];
    if (raw is! String || raw.isEmpty) return null;
    final id = space['space_id'] as String;
    final k = await keys(id);
    final pt = await HubCrypto.openSym(k.keys[1]!, unb64u(raw), HubCrypto.metaAad(id));
    return (jsonDecode(utf8.decode(pt)) as Map).cast<String, dynamic>();
  }

  /// Meta eines Space setzen (Schlüssel der Epoche 1).
  Future<Map<String, dynamic>> setMeta(String spaceId, Map<String, dynamic> meta) async {
    final k = await keys(spaceId);
    final ct = await HubCrypto.sealSym(k.keys[1]!, utf8Bytes(jsonEncode(meta)), HubCrypto.metaAad(spaceId));
    return api.setSpaceMeta(spaceId, b64u(ct));
  }

  Future<Map<String, dynamic>> _wrap(String spaceId, int epoch, List<int> key, String recipient, List<int> encPk) async {
    final ctx = HubCrypto.spaceKeyContext(spaceId, epoch, recipient);
    final wrapped = await HubCrypto.sealPk(encPk, key, ctx);
    final sig = await HubCrypto.sign(account.identity.sign, HubCrypto.wrapSigMsg(ctx, wrapped));
    return {'user_id': recipient, 'epoch': epoch, 'wrapped': b64u(wrapped), 'signer_id': account.userId, 'signature': b64u(sig)};
  }

  /// Öffentliche Identität eines Kontos holen und (TOFU) merken.
  Future<PublicIdentity> identityOf(String userId) async {
    if (userId == account.userId) return account.identity.public;
    final known = account.pinned[userId];
    if (known != null) return known.identity;
    final id = await api.userIdentity(userId);
    return account.pin(userId, id).identity;
  }

  /// Schlüssel eines Space laden (Wraps prüfen und entpacken).
  Future<SpaceKeys> keys(String spaceId, {bool refresh = false}) async {
    final cached = _keys[spaceId];
    if (cached != null && !refresh) return cached;
    final keys = <int, Uint8List>{...?cached?.keys};
    for (final w in await api.wraps(spaceId)) {
      final epoch = w['epoch'] as int;
      if (keys.containsKey(epoch)) continue;
      final signer = await identityOf(w['signer_id'] as String);
      final ctx = HubCrypto.spaceKeyContext(spaceId, epoch, account.userId);
      final wrapped = unb64u(w['wrapped'] as String);
      if (!await HubCrypto.verify(signer.signPk, HubCrypto.wrapSigMsg(ctx, wrapped), unb64u(w['signature'] as String))) {
        continue; // gefälschter Wrap – ignorieren
      }
      keys[epoch] = await HubCrypto.openPk(account.identity.encSk, wrapped, ctx);
    }
    if (!keys.containsKey(1)) throw StateError('Kein Schlüssel für $spaceId (noch kein Wrap für dieses Konto)');
    return _keys[spaceId] = SpaceKeys(spaceId, keys, await HubCrypto.recordIdKey(keys[1]!, spaceId));
  }

  /// Fehlende Wraps ergänzen und nach Entfernen rotieren (§ 7.3).
  Future<Map<String, dynamic>> maintain(Map<String, dynamic> space) async {
    final id = space['space_id'] as String;
    final k = await keys(id, refresh: true);
    if (space['rotation_needed'] == true) {
      final epoch = (space['epoch'] as int) + 1;
      final key = HubCrypto.randomBytes(32);
      final wraps = [
        for (final m in (space['members'] as List).cast<Map>())
          await _wrap(id, epoch, key, m['user_id'] as String, (await identityOf(m['user_id'] as String)).encPk),
      ];
      try {
        space = await api.rotate(id, epoch, wraps);
        k.keys[epoch] = key;
      } on HubApiException catch (e) {
        if (!e.isStaleEpoch) rethrow; // ein anderes Gerät war schneller
        space = await api.space(id);
        await keys(id, refresh: true);
      }
    }
    final missing = (space['missing_wraps'] as List).cast<String>();
    if (missing.isNotEmpty) {
      final wraps = <Map<String, dynamic>>[];
      for (final uid in missing) {
        final PublicIdentity id2;
        try {
          id2 = await identityOf(uid);
        } on IdentityChangedException {
          continue; // erst nach Bestätigung durch den Nutzer
        }
        for (final e in k.keys.entries) {
          wraps.add(await _wrap(id, e.key, e.value, uid, id2.encPk));
        }
      }
      if (wraps.isNotEmpty) space = await api.addWraps(id, wraps);
    }
    return space;
  }

  Future<RemoteRecord> _open(String spaceId, SpaceKeys k, Map<String, dynamic> r) async {
    final epoch = r['epoch'] as int;
    var key = k.keys[epoch];
    if (key == null) {
      k = await keys(spaceId, refresh: true);
      key = k.keys[epoch];
      if (key == null) throw StateError('Schlüssel für Epoche $epoch fehlt');
    }
    final id = r['id'] as String;
    final pt = await HubCrypto.openSym(key, unb64u(r['ciphertext'] as String), HubCrypto.recordAad(spaceId, id, epoch));
    final j = jsonDecode(utf8.decode(pt)) as Map<String, dynamic>;
    // Die ID muss zu Sammlung/Schlüssel passen – sonst wurde umgehängt.
    if (await HubCrypto.recordId(k.idKey, j['c'] as String, j['k'] as String) != id) {
      throw const HubCryptoException('Datensatz-ID passt nicht zum Inhalt');
    }
    final hlc = j['hlc'] as int;
    clock.observe(hlc);
    return RemoteRecord(
      collection: j['c'] as String, key: j['k'] as String, hlc: hlc,
      node: j['node'] as String? ?? '', by: j['by'] as String? ?? '', deleted: j['del'] == true,
      data: ((j['d'] as Map?) ?? const {}).cast<String, dynamic>(), rev: r['rev'] as int,
    );
  }

  /// Einen Space abholen und hochladen.
  Future<SyncResult> syncSpace(String spaceId) async {
    final res = SyncResult();
    var k = await keys(spaceId);

    // 1. Abholen.
    var since = await adapter.cursor(spaceId);
    while (true) {
      final page = await api.changes(spaceId, since);
      for (final r in (page['changes'] as List).cast<Map<String, dynamic>>()) {
        final rec = await _open(spaceId, k, r);
        k = _keys[spaceId]!;
        final wins = remoteWins(rec, await adapter.localVersion(spaceId, rec.collection, rec.key));
        await adapter.applyRemote(spaceId, rec, apply: wins);
        res.pulled++;
        if (wins) res.applied++;
      }
      since = page['next'] as int;
      await adapter.saveCursor(spaceId, since);
      if (page['more'] != true) break;
    }

    // 2. Hochladen (bis zu drei Runden bei Konflikten).
    var todo = await adapter.pending(spaceId);
    for (var round = 0; round < 3 && todo.isNotEmpty; round++) {
      final epoch = k.epoch;
      final byId = <String, LocalRecord>{};
      final changes = <Map<String, dynamic>>[];
      for (final l in todo) {
        final id = await HubCrypto.recordId(k.idKey, l.collection, l.key);
        byId[id] = l;
        final pt = utf8Bytes(jsonEncode({
          'v': 1, 'c': l.collection, 'k': l.key, 'hlc': l.hlc, 'node': account.deviceId,
          'by': account.userId, 'del': l.deleted, 'd': l.deleted ? const {} : l.data,
        }));
        final ct = await HubCrypto.sealSym(k.keys[epoch]!, pt, HubCrypto.recordAad(spaceId, id, epoch));
        changes.add({'id': id, 'base_rev': l.baseRev, 'epoch': epoch, 'deleted': l.deleted, 'ciphertext': b64u(ct)});
      }
      final retry = <LocalRecord>[];
      final Map<String, dynamic> out;
      try {
        out = await api.push(spaceId, changes);
      } on HubApiException catch (e) {
        if (!e.isStaleEpoch) rethrow;
        k = await keys(spaceId, refresh: true);
        continue;
      }
      for (final r in (out['results'] as List).cast<Map<String, dynamic>>()) {
        final l = byId[r['id']]!;
        if (r['status'] == 'ok') {
          await adapter.markPushed(spaceId, l.collection, l.key, r['rev'] as int, l.hlc);
          res.pushed++;
          continue;
        }
        res.conflicts++;
        final cur = r['current'] as Map<String, dynamic>?;
        if (cur == null) {
          retry.add(LocalRecord(collection: l.collection, key: l.key, hlc: l.hlc, baseRev: 0, deleted: l.deleted, data: l.data));
          continue;
        }
        final rec = await _open(spaceId, k, cur);
        final wins = remoteWins(rec, LocalVersion(l.hlc, account.deviceId));
        await adapter.applyRemote(spaceId, rec, apply: wins);
        if (!wins) {
          retry.add(LocalRecord(collection: l.collection, key: l.key, hlc: l.hlc, baseRev: rec.rev, deleted: l.deleted, data: l.data));
        }
      }
      todo = retry;
    }
    return res;
  }

  /// Alle Spaces dieser App (und auf Wunsch des gemeinsamen `hub`-Bereichs
  /// mit den Profilen) pflegen und synchronisieren. Spaces, für die noch
  /// kein Schlüssel verpackt wurde (gerade beigetreten), werden übersprungen.
  Future<Map<String, SyncResult>> syncAll({bool includeHub = true}) async {
    final out = <String, SyncResult>{};
    for (var s in await api.spaces()) {
      final app = s['app'];
      if (app != account.app && !(includeHub && app == 'hub')) continue;
      try {
        s = await maintain(s);
      } on StateError {
        continue;
      }
      out[s['space_id'] as String] = await syncSpace(s['space_id'] as String);
    }
    return out;
  }
}
