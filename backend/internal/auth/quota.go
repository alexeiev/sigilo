package auth

import (
	"context"
	"strconv"
	"time"
)

// The first accepted request opens a bounded window. The existing TTL is
// unchanged by increments, including during bursts and rejected requests.
const takeQuota = `
local count = redis.call('GET', KEYS[1])
if not count then
    redis.call('SET', KEYS[1], '1', 'PX', ARGV[2])
    return 0
end
local remaining = redis.call('PTTL', KEYS[1])
if remaining < 0 then return -1 end
if tonumber(count) >= tonumber(ARGV[1]) then
    return math.max(1, remaining)
end
redis.call('INCR', KEYS[1])
return 0
`

type QuotaExceeded struct {
	RetryAfter int
}

func (e QuotaExceeded) Error() string { return "request quota exceeded" }

func (s *Service) TakeQuota(ctx context.Context, bucket, subject string, limit int) error {
	if _, err := s.store.lease.Check(); err != nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	key := s.store.key("quota:"+bucket, subject)
	command := s.store.client.B().Eval().Script(takeQuota).Numkeys(1).Key(key).
		Arg(strconv.Itoa(limit), strconv.FormatInt(time.Minute.Milliseconds(), 10)).Build()
	wait, err := s.store.client.Do(ctx, command).AsInt64()
	switch {
	case err != nil || wait < 0 || wait > time.Minute.Milliseconds():
		return ErrUnavailable
	case wait > 0:
		return QuotaExceeded{RetryAfter: int((wait + 999) / 1000)}
	default:
		if _, err := s.store.lease.Check(); err != nil {
			return ErrUnavailable
		}
		return nil
	}
}
