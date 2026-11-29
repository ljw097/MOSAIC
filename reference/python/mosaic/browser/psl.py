"""사이트(eTLD+1) 판정: Mozilla Public Suffix List 기반.

사이트별 출구 격리와 쿠키 저장소가 이 판정에 기대므로, 손으로 관리하는 접미사 목록을 쓰면 안 된다.
예를 들어 co.nz가 빠져 있으면 attacker.co.nz와 victim.co.nz가 같은 사이트가 되고, Domain=co.nz 쿠키가
남의 사이트로 전송된다 (2차 외부 감사 MOSAIC-02). publicsuffixlist 패키지는 목록을 내장하므로 실행 중에
네트워크로 목록을 받지 않는다 (받는 행위 자체가 누출이다).
"""
from __future__ import annotations

import ipaddress

from publicsuffixlist import PublicSuffixList

_PSL = PublicSuffixList()


def normalize(host: str) -> str:
    host = (host or "").strip().strip("[]").rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii") if host and not host.isascii() else host
    except UnicodeError:
        return host


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(normalize(host))
        return True
    except ValueError:
        return False


def is_public_suffix(domain: str) -> bool:
    """co.nz, com, github.io처럼 누구나 그 아래에 사이트를 만들 수 있는 접미사인가. 한 단어 이름도 포함."""
    d = normalize(domain)
    return not d or "." not in d or _PSL.is_public(d)


def site_of(host: str) -> str:
    """등록 가능한 도메인(eTLD+1). IP 주소와 공개 접미사 자체는 그대로 하나의 사이트로 본다."""
    h = normalize(host)
    if not h or is_ip(h):
        return h
    return _PSL.privatesuffix(h) or h
