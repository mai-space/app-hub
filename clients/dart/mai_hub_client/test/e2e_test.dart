// Ende-zu-Ende gegen einen laufenden Server:
//   HUB_E2E_URL=http://localhost:8080 HUB_E2E_SETUP=<code> dart test test/e2e_test.dart
@TestOn('vm')
library;

import 'dart:io';

import 'package:mai_hub_client/mai_hub_client.dart';
import 'package:test/test.dart';

/// Minimaler Speicher, wie ihn eine App mit drift umsetzen würde.
class MemoryAdapter implements HubSyncAdapter {
  final rows = <String, Map<String, dynamic>>{}; // "c/k" → {data, hlc, node, rev, dirty, deleted}
  final cursors = <String, int>{};
  final String node;
  MemoryAdapter(this.node);

  void write(String c, String k, Map<String, dynamic> data, int hlc, {bool deleted = false}) {
    final old = rows['$c/$k'];
    rows['$c/$k'] = {'data': data, 'hlc': hlc, 'node': node, 'rev': old?['rev'] ?? 0, 'dirty': true, 'deleted': deleted};
  }

  @override
  Future<int> cursor(String spaceId) async => cursors[spaceId] ?? 0;
  @override
  Future<void> saveCursor(String spaceId, int cursor) async => cursors[spaceId] = cursor;
  @override
  Future<List<LocalRecord>> pending(String spaceId) async => [
        for (final e in rows.entries)
          if (e.value['dirty'] == true)
            LocalRecord(
              collection: e.key.split('/')[0], key: e.key.split('/')[1], hlc: e.value['hlc'] as int,
              baseRev: e.value['rev'] as int, deleted: e.value['deleted'] as bool,
              data: (e.value['data'] as Map).cast<String, dynamic>(),
            ),
      ];
  @override
  Future<LocalVersion?> localVersion(String spaceId, String c, String k) async {
    final r = rows['$c/$k'];
    return r == null ? null : LocalVersion(r['hlc'] as int, r['node'] as String);
  }

  @override
  Future<void> applyRemote(String spaceId, RemoteRecord r, {required bool apply}) async {
    final id = '${r.collection}/${r.key}';
    if (apply) {
      rows[id] = {'data': r.data, 'hlc': r.hlc, 'node': r.node, 'rev': r.rev, 'dirty': false, 'deleted': r.deleted};
    } else {
      rows[id]!['rev'] = r.rev;
    }
  }

  @override
  Future<void> markPushed(String spaceId, String c, String k, int rev, int hlc) async {
    final r = rows['$c/$k']!;
    r['rev'] = rev;
    if (r['hlc'] == hlc) r['dirty'] = false;
  }
}

void main() {
  final url = Platform.environment['HUB_E2E_URL'];
  final setup = Platform.environment['HUB_E2E_SETUP'];

  test('Familie teilt einen Haushalts-Space Ende-zu-Ende verschlüsselt', () async {
    final info = await HubApi.info(url!);
    expect(info['protocol'], 1);
    final suffix = DateTime.now().microsecondsSinceEpoch.toRadixString(36);

    // Alex richtet den Server ein (oder ist schon Admin aus einem früheren Lauf: dann offen/Einladung nötig).
    final alexAcc = await HubAccount.create(server: url, app: 'household', handle: 'alex$suffix', identity: await Identity.generate());
    await HubApi.register(alexAcc, setupCode: info['needs_setup'] == true ? setup : null, inviteCode: null);
    final alex = HubApi(alexAcc);
    final fam = await alex.createFamily();
    final familyId = fam['family_id'] as String;
    final invite = await alex.createInvite(familyId, familyName: 'Familie Beispiel');
    final parsed = HubLink.tryParse(invite.encode()) as InviteLink;
    expect(parsed.familyName, 'Familie Beispiel');

    // Sam tritt per Einladung bei und prüft den Sicherheitscode.
    final samAcc = await HubAccount.create(server: url, app: 'household', handle: 'sam$suffix', identity: await Identity.generate());
    final reg = await HubApi.register(samAcc, inviteCode: parsed.code);
    final members = (((reg['families'] as List).first as Map)['members'] as List).cast<Map>();
    final alexMember = members.firstWhere((m) => m['user_id'] == alexAcc.userId);
    final alexId = PublicIdentity.fromJson((alexMember['identity'] as Map).cast<String, dynamic>());
    expect((await alexId.fingerprint()).replaceAll(' ', ''), parsed.fingerprint);
    samAcc.pin(alexAcc.userId, alexId, verified: true);
    final sam = HubApi(samAcc);

    final aStore = MemoryAdapter(alexAcc.deviceId);
    final sStore = MemoryAdapter(samAcc.deviceId);
    final aSync = HubSync(alex, aStore);
    final sSync = HubSync(sam, sStore);

    final space = await aSync.ensureSpace(kind: 'family', familyId: familyId);
    final sid = space['space_id'] as String;
    aStore.write('task', 'laundry', {'title': 'Wäsche', 'every_days': 3}, aSync.stamp());
    await aSync.syncAll(); // verpackt auch für Sam und lädt hoch

    await sSync.syncAll();
    expect(sStore.rows['task/laundry']!['data'], {'title': 'Wäsche', 'every_days': 3});

    // Gleichzeitige Änderung: Sam später → Sam gewinnt auf beiden Geräten.
    aStore.write('task', 'laundry', {'title': 'Wäsche (Alex)'}, aSync.stamp());
    await Future<void>.delayed(const Duration(milliseconds: 5));
    sStore.write('task', 'laundry', {'title': 'Wäsche (Sam)'}, sSync.stamp());
    await sSync.syncSpace(sid);
    final r = await aSync.syncSpace(sid);
    expect(r.conflicts, greaterThanOrEqualTo(0));
    await sSync.syncSpace(sid);
    expect(aStore.rows['task/laundry']!['data'], {'title': 'Wäsche (Sam)'});
    expect(sStore.rows['task/laundry']!['data'], {'title': 'Wäsche (Sam)'});

    // Geteilter Space mit verschlüsselter Meta (z. B. Akte eines Kindes).
    final shared = await aSync.createSharedSpace(familyId: familyId, members: [samAcc.userId], meta: {'profile': 'p-kind'});
    final shid = shared['space_id'] as String;
    aStore.write('note', 'n1', {'text': 'Impfung'}, aSync.stamp());
    await aSync.syncSpace(shid);
    final seen = (await sam.spaces(app: 'household')).firstWhere((s) => s['space_id'] == shid);
    expect(await sSync.openMeta(seen), {'profile': 'p-kind'});
    await sSync.syncSpace(shid);
    expect(sStore.rows['note/n1']!['data'], {'text': 'Impfung'});
    await aSync.setMeta(shid, {'profile': 'p-kind', 'v': 2});
    expect(await sSync.openMeta(await sam.space(shid)), {'profile': 'p-kind', 'v': 2});
    await alex.removeSpaceMember(shid, samAcc.userId);
    expect((await sam.spaces(app: 'household')).where((s) => s['space_id'] == shid), isEmpty);

    // Zweite App desselben Kontos per Kopplungs-Link.
    final link = await alex.createDeviceLink();
    final secret = await HubApi.fetchLink(HubLink.tryParse(link.encode()) as DeviceLink);
    final mealAcc = await HubAccount.create(server: url, app: 'mealprep', handle: secret['handle'] as String, identity: await Identity.fromSecret(secret));
    mealAcc.userId = secret['user_id'] as String;
    await HubApi.enroll(mealAcc);
    final meal = HubApi(mealAcc);
    // App-Bindung: Meal Prep sieht den Haushalts-Space nicht.
    expect((await meal.spaces()).where((s) => s['app'] == 'household'), isEmpty);

    // Wiederherstellungsschlüssel.
    final rk = await alex.setupRecovery();
    final rec = await HubApi.recover(url, alexAcc.handle, rk);
    expect(rec['user_id'], alexAcc.userId);

    // Entfernen + Rotation: Sam verliert den Zugriff, Alex rotiert beim nächsten Sync.
    await alex.removeMember(familyId, samAcc.userId);
    await expectLater(sam.changes(sid, 0), throwsA(isA<HubApiException>()));
    await aSync.syncAll();
    expect((await alex.space(sid))['epoch'], 2);
    aStore.write('task', 'trash', {'title': 'Müll'}, aSync.stamp());
    final r2 = await aSync.syncSpace(sid);
    expect(r2.pushed, 1);

    // Konto wieder laden (gespeicherter Stand) und weiter anmelden.
    final restored = await HubAccount.decode(alexAcc.encode());
    expect((await HubApi(restored).me())['user_id'], alexAcc.userId);
  }, skip: url == null ? 'HUB_E2E_URL nicht gesetzt' : false, timeout: const Timeout(Duration(minutes: 2)));
}
