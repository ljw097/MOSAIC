"""브라우저 서버가 그리는 페이지(새 탭, 경고, 다운로드 등)의 문자열. 기본은 영어."""
from __future__ import annotations

LANGS = ("en", "ko")
DEFAULT = "en"

STRINGS: dict[str, dict[str, str]] = {
    "en": {
        "bar.multi.title": "This site reassembles fragments received from different exits itself (end-to-end encrypted)",
        "bar.multi": "◇ Multi-entry", "bar.mosaic.title": "No exit, end-to-end encrypted",
        "bar.http": "⚠ Unencrypted HTTP connection. The exit node can see this page.",
        "bar.placeholder": "Address or https://...", "bar.go": "Go", "bar.newid.title": "Clear cookies + new exits",
        "bar.newid": "New identity", "bar.status": "Status",
        "err.title": "Can't connect", "err.head": "This page can't be reached",
        "err.body": "<p>The request failed somewhere on the mixnet path, at the exit, or at the destination server. "
                    "Try again in a moment, or use <b>New identity</b> to switch to different exits.</p>",
        "err.retry": "Try again", "err.newtab": "Open new tab", "err.scheme": "Only http and https addresses are supported.",
        "err.form": "Invalid form target",
        "blocked.title": "Blocked", "blocked.head": "A navigation that would leave the mixnet was blocked",
        "blocked.body": "<p>This page tried to go straight to another address without going through the MOSAIC proxy. "
                        "That would have revealed your real IP address, so the browser reverted it. It may be a link "
                        "that slipped past the sanitizer — use another route on this site if you can.</p>",
        "newid.title": "New identity",
        "newid.body": "<h2>New identity</h2><p>All cookies were cleared. Every site now uses a new exit.</p>",
        "start.title": "New tab", "start.tagline": "Anonymous browsing over a mixnet",
        "start.placeholder": "Search or enter address", "start.search": "Search", "start.go": "Go",
        "start.tag.cover": "Cover traffic on", "start.tag.split": "Split routing (diamond paths)",
        "start.tag.link": "Links: X25519 + ML-KEM-768", "start.tag.scripts": "Scripts blocked",
        "start.tag.profile": "Profile: {p}", "start.native": "MOSAIC native", "start.modes": "How you connect",
        "start.tile.multi": "Multi-entry · server reassembles", "start.tile.svc": "◇ .mosaic service",
        "start.m.multi": "◇ Multi-entry", "start.m.multi.k": "Strongest",
        "start.m.multi.p": "The server reassembles fragments arriving from different exits. An exit only ever sees "
                           "one fragment per message — and only as end-to-end ciphertext.",
        "start.m.mosaic.k": "No exit", "start.m.mosaic.p": "End-to-end encrypted to the service. Neither side learns the other's IP.",
        "start.m.https.k": "Via exit",
        "start.m.https.p": "Sites that don't speak MOSAIC. One exit connects for you, but TLS keeps it from reading the "
                           "content and mixing keeps it from tracing you.",
        "status.title": "Status", "status.head": "MOSAIC client status",
        "status.note": "sent_cover/sent_loop: cover traffic; recv_dummy: dummy frames sent by the gateway.",
        "https.title": "HTTPS-only mode", "https.head": "An unencrypted connection was blocked",
        "https.body": "<p>This site doesn't support MOSAIC, so an <b>exit node</b> makes the last hop for you. "
                      "HTTP isn't encrypted: whoever controls the exit could read and change the page, what you type, "
                      "and your cookies. The exit doesn't know who you are — but a name or account in the content "
                      "is enough to identify you.</p><p>Connections an exit can't read at all: <b>HTTPS</b>, "
                      "<b>.mosaic</b>, and <b>◇ multi-entry</b> sites.</p>",
        "https.open": "Open with HTTPS (recommended)", "https.continue": "Continue over HTTP anyway",
        "dl.title": "Download file", "dl.head": "Save this file?",
        "dl.body": "<p>This file was fetched through the mixnet. But the <b>program you open it with</b> (PDF viewer, "
                   "office suite, media player…) may load links or images inside it directly, without MOSAIC — "
                   "revealing your real IP address. Open it offline or in an isolated environment.</p>",
        "dl.save": "I understand — save", "dl.cancel": "Cancel", "dl.expired": "This download has expired",
    },
    "ko": {
        "bar.multi.title": "이 사이트는 서로 다른 출구에서 조각을 받아 서버가 직접 합칩니다 (종단 간 암호화)",
        "bar.multi": "◇ 다중 입구", "bar.mosaic.title": "출구 없음, 종단 간 암호화",
        "bar.http": "⚠ 암호화되지 않은 HTTP 연결입니다. 출구 노드가 내용을 볼 수 있습니다.",
        "bar.placeholder": "주소 또는 https://...", "bar.go": "이동", "bar.newid.title": "쿠키 삭제 + 새 출구",
        "bar.newid": "새 신원", "bar.status": "상태",
        "err.title": "연결할 수 없음", "err.head": "이 페이지에 연결할 수 없습니다",
        "err.body": "<p>믹스넷 경로나 출구, 목적지 서버에서 요청이 실패했습니다. 잠시 후 다시 시도하거나 "
                    "<b>새 신원</b>으로 다른 출구를 써 보세요.</p>",
        "err.retry": "다시 시도", "err.newtab": "새 탭으로", "err.scheme": "http/https 주소만 지원합니다.",
        "err.form": "잘못된 폼 대상",
        "blocked.title": "차단됨", "blocked.head": "믹스넷 밖으로 나가는 이동을 막았습니다",
        "blocked.body": "<p>이 페이지가 MOSAIC 프록시를 거치지 않고 다른 주소로 직접 이동하려 했습니다. 그대로 두면 "
                        "실제 IP가 드러나므로 셸이 이동을 되돌렸습니다. 정화기를 우회한 링크일 수 있으니, "
                        "가능하면 이 사이트의 다른 경로를 이용하세요.</p>",
        "newid.title": "새 신원",
        "newid.body": "<h2>새 신원</h2><p>쿠키를 모두 지웠습니다. 이제부터 모든 사이트가 새 출구를 씁니다.</p>",
        "start.title": "새 탭", "start.tagline": "믹스넷 위의 익명 브라우저",
        "start.placeholder": "검색하거나 주소 입력", "start.search": "검색", "start.go": "이동",
        "start.tag.cover": "커버 트래픽 동작 중", "start.tag.split": "조각 분할 (마름모 경로)",
        "start.tag.link": "링크 X25519 + ML-KEM-768", "start.tag.scripts": "스크립트 차단",
        "start.tag.profile": "프로파일: {p}", "start.native": "MOSAIC 네이티브", "start.modes": "연결 방식",
        "start.tile.multi": "다중 입구 · 서버가 직접 합침", "start.tile.svc": "◇ .mosaic 서비스",
        "start.m.multi": "◇ 다중 입구", "start.m.multi.k": "가장 강함",
        "start.m.multi.p": "서버가 서로 다른 출구에서 조각을 받아 직접 합칩니다. 출구는 메시지당 조각 하나, 그것도 "
                           "종단 간 암호문만 봅니다.",
        "start.m.mosaic.k": "출구 없음", "start.m.mosaic.p": "상대 서비스까지 종단 간 암호화. 서로의 IP를 모릅니다.",
        "start.m.https.k": "출구 경유",
        "start.m.https.p": "MOSAIC을 모르는 사이트. 출구 1곳이 연결하지만 TLS 때문에 내용을 못 보고, 믹싱 때문에 "
                           "당신을 추적할 수 없습니다.",
        "status.title": "상태", "status.head": "MOSAIC 클라이언트 상태",
        "status.note": "sent_cover/sent_loop: 커버 트래픽, recv_dummy: 게이트웨이가 보낸 더미 프레임 수.",
        "https.title": "HTTPS 전용 모드", "https.head": "암호화되지 않은 연결을 막았습니다",
        "https.body": "<p>이 사이트는 MOSAIC을 지원하지 않아 마지막 구간을 <b>출구 노드</b>가 대신 연결합니다. "
                      "HTTP는 암호화되지 않아서, 출구를 장악한 사람이 페이지 내용, 입력값, 쿠키를 읽고 바꿀 수 있습니다. "
                      "누가 보냈는지는 출구도 모르지만, 내용에 이름이나 계정이 들어 있으면 그것만으로 신원이 드러납니다.</p>"
                      "<p>출구가 내용을 전혀 볼 수 없는 연결: <b>HTTPS</b>, <b>.mosaic</b>, <b>◇ 다중 입구</b> 사이트.</p>",
        "https.open": "HTTPS로 열기 (권장)", "https.continue": "위험을 감수하고 HTTP로 계속",
        "dl.title": "파일 다운로드", "dl.head": "이 파일을 저장할까요?",
        "dl.body": "<p>이 파일은 믹스넷으로 받았습니다. 하지만 <b>파일을 여는 프로그램</b>(PDF 뷰어, 오피스, 미디어 "
                   "플레이어 등)은 문서에 들어 있는 링크나 이미지를 MOSAIC을 거치지 않고 직접 불러올 수 있고, "
                   "그러면 실제 IP가 드러납니다. 인터넷이 끊긴 상태에서 열거나, 격리된 환경에서 여는 것을 권합니다.</p>",
        "dl.save": "위험을 이해하고 저장", "dl.cancel": "취소", "dl.expired": "만료된 다운로드입니다",
    },
}


def tr(lang: str, key: str, **kw) -> str:
    s = STRINGS.get(lang, STRINGS[DEFAULT]).get(key) or STRINGS[DEFAULT][key]
    return s.format(**kw) if kw else s


def missing() -> dict[str, set[str]]:
    """언어별 누락 키 (테스트용)."""
    base = set(STRINGS[DEFAULT])
    return {l: base - set(STRINGS[l]) for l in LANGS}
