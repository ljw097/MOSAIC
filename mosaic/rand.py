"""보안에 쓰이는 모든 무작위성의 단일 출처: 운영체제 CSPRNG.

경로·게이트웨이·출구 선택, 홉 지연, Poisson 송신 간격, 분할(k, n) 정책은 모두 익명성에 직접 영향을 준다.
파이썬 `random` 모듈의 Mersenne Twister는 출력 624개만 보면 내부 상태를 복원해 앞으로의 선택을 예측할 수
있으므로 쓰면 안 된다 (2차 외부 감사 MOSAIC-06). SystemRandom은 os.urandom을 쓰며 같은 API를 제공한다.
테스트에서 재현 가능한 난수가 필요하면 rng 인자로 별도의 random.Random(seed)를 명시적으로 넘긴다.
"""
import random

rng = random.SystemRandom()

__all__ = ["rng"]
