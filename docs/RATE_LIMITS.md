# Rate-limit and concurrency tuning

Defaults (config.yaml): `rate_limit_global: 20`, `rate_limit_per_host: 5`,
`circuit_threshold: 5`, `circuit_cooldown: 30`, `concurrency: 50`.

## Profiles
- **Local/single node**: global 20/s, per-host 5/s, concurrency 50.
- **Distributed (N workers)**: global `20*N`/s, per-host 5/s, concurrency 20–50
  per worker; shard with `--shard-index/--shard-count`.
- **Aggressive (authorized, high-capacity target)**: global 50/s, per-host 10/s,
  concurrency 100; watch `http_429_total` and breaker state.

## Signals
- `http_429_total` rising → lower global/per-host.
- Circuit open (`circuit_threshold` failures) → increase cooldown or fix target.
- `Progress ... failed=` rising → reduce concurrency.

## API
- nginx `limit_req` (120 r/m, burst 20) in `deploy/nginx/tls.conf`.
- API key limiter: `rate_limit`/`rate_window` in `create_app`.
- `/metrics` restricted to internal CIDRs.

## DNS
- `dns_retries: 2`, `dns_timeout: 5`; raise retries on flaky resolvers.
- `progress_step` controls console noise (default 1%).