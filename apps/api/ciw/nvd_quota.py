"""Share NVD's public request allowance between live and historical collection."""
import math
from time import sleep

from redis.exceptions import RedisError

from ciw.config import cache
from ciw.intel_sources import SourceError

KEY = "ciw:nvd:next-request"
INTERVAL_MS = 6100
RESERVE = """
local remaining = redis.call('PTTL', KEYS[1])
if remaining > 0 then return remaining end
redis.call('SET', KEYS[1], '1', 'PX', ARGV[1])
return 0
"""
POSTPONE = """
if redis.call('PTTL', KEYS[1]) < tonumber(ARGV[1]) then
    redis.call('SET', KEYS[1], '1', 'PX', ARGV[1])
end
return 0
"""


def acquire():
    try:
        while delay := cache().eval(RESERVE, 1, KEY, INTERVAL_MS):
            if delay > INTERVAL_MS:
                raise SourceError("source_rate_limited", True, math.ceil(delay / 1000))
            sleep(delay / 1000)
    except RedisError:
        raise SourceError("source_quota_unavailable", True, 60) from None


def postpone(seconds):
    try:
        cache().eval(POSTPONE, 1, KEY, max(seconds * 1000, INTERVAL_MS))
    except RedisError:
        raise SourceError("source_quota_unavailable", True, seconds) from None
