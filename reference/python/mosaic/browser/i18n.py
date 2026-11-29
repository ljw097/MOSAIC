"""브라우저 서버가 그리는 페이지(새 탭, 경고, 다운로드 등)의 문자열. 기본은 영어.

원본은 Rust 크레이트가 가진 JSON(crates/mosaic-browser/i18n/*.json)이다. 이 패키지의 i18n_data는 그곳을 가리키는
심볼릭 링크다. 두 구현이 같은 번역을 쓴다.
"""
from __future__ import annotations

import json
import pathlib

_DIR = pathlib.Path(__file__).with_name("i18n_data")
DEFAULT = "en"
STRINGS: dict[str, dict[str, str]] = {
    p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(_DIR.glob("*.json"))
}
LANGS = tuple(sorted(STRINGS, key=lambda l: (l != DEFAULT, l)))


def tr(lang: str, key: str, **kw) -> str:
    s = STRINGS.get(lang, STRINGS[DEFAULT]).get(key) or STRINGS[DEFAULT][key]
    return s.format(**kw) if kw else s


def missing() -> dict[str, set[str]]:
    """언어별 누락 키 (테스트용)."""
    base = set(STRINGS[DEFAULT])
    return {l: base - set(STRINGS[l]) for l in LANGS}
