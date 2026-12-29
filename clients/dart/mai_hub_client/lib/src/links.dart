/// `maihub:1/…`-Links für QR-Codes und Übergabe zwischen Apps (§ 6.5, § 7.2).
sealed class HubLink {
  const HubLink(this.server);
  final String server;

  static HubLink? tryParse(String raw) {
    final t = raw.trim();
    final i = t.indexOf('?');
    if (i < 0) return null;
    final head = t.substring(0, i);
    final Map<String, String> q;
    try {
      q = Uri.splitQueryString(t.substring(i + 1));
    } on FormatException {
      return null;
    }
    final s = q['s'];
    if (s == null || s.isEmpty) return null;
    switch (head) {
      case 'maihub:1/invite':
        final code = q['i'];
        if (code == null || code.isEmpty) return null;
        return InviteLink(server: s, code: code, fingerprint: q['fp'] ?? '', familyName: q['n'] ?? '');
      case 'maihub:1/link':
        final l = q['l'], k = q['k'];
        if (l == null || k == null) return null;
        return DeviceLink(server: s, linkId: l, secret: k);
    }
    return null;
  }

  String encode();

  static String _q(Map<String, String> m) =>
      m.entries.where((e) => e.value.isNotEmpty).map((e) => '${e.key}=${Uri.encodeQueryComponent(e.value)}').join('&');
}

class InviteLink extends HubLink {
  const InviteLink({required String server, required this.code, this.fingerprint = '', this.familyName = ''}) : super(server);
  final String code;

  /// Sicherheitscode des Einladenden, ohne Leerzeichen.
  final String fingerprint;
  final String familyName;

  @override
  String encode() => 'maihub:1/invite?${HubLink._q({'s': server, 'i': code, 'fp': fingerprint.replaceAll(' ', ''), 'n': familyName})}';
}

class DeviceLink extends HubLink {
  const DeviceLink({required String server, required this.linkId, required this.secret}) : super(server);
  final String linkId;

  /// b64u link_secret – nie loggen.
  final String secret;

  @override
  String encode() => 'maihub:1/link?${HubLink._q({'s': server, 'l': linkId, 'k': secret})}';
}
