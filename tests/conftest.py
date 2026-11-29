"""테스트 공통 설정: 합의 주기를 1초로 줄인다 (운영 기본값 300초). 망이 몇 초 안에 수렴하게."""
import os

os.environ.setdefault("MOSAIC_CONSENSUS_PERIOD", "1")

from mosaic import directory as D  # noqa: E402

D.CONSENSUS_PERIOD = int(os.environ["MOSAIC_CONSENSUS_PERIOD"])
