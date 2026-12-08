# Valkey & Redis Guard

**Zero-Dependency Valkey & Redis (`valkey.conf` / `redis.conf`) Security, ACL & Memory-Eviction Auditor.**

- **Live Privacy-Safe Web Auditor (100% Client-Side):** https://ontechnologyco.github.io/valkey-redis-guard/
- **Release ZIP:** https://github.com/OnTechnologyCo/valkey-redis-guard/releases/tag/v1.0.0

## Why Valkey & Redis Guard?
Exposed or misconfigured `valkey.conf` / `redis.conf` instances cause both remote compromise (`bind 0.0.0.0`, `protected-mode no`, `default nopass`, unblocked `FLUSHALL`/`CONFIG`) and production OOM outages (`maxmemory 0`, `noeviction`). `valkey-redis-guard` audits configs in milliseconds with zero dependencies.

## 8 Valkey / Redis Security & Memory Rules
| Rule | Severity | Category | Check |
|---|---|---|---|
| `VAL-001` | CRITICAL | Network Exposure | Wildcard bind (`0.0.0.0`, `*`, `::`) |
| `VAL-002` | CRITICAL | Network Safety Net | `protected-mode no` disabled |
| `VAL-003` | CRITICAL | Authentication | Missing `requirepass`, `aclfile`, or authenticated ACL users |
| `VAL-004` | HIGH | Credential Strength | Weak `requirepass` (`<16` chars/placeholder) or `user default on nopass` |
| `VAL-005` | HIGH | Command Hardening | Missing `-@dangerous` ACL or `rename-command` on `FLUSHALL`/`CONFIG` |
| `VAL-006` | HIGH | Memory Safety | Missing or zero `maxmemory` cap (host OOMKill risk) |
| `VAL-007` | MEDIUM | Eviction Policy | Missing `maxmemory-policy` or `noeviction` write-failure risk |
| `VAL-008` | MEDIUM | Transport Encryption | Plaintext `port` enabled without `tls-port` |

## Quickstart (CLI)
```bash
python cli/valkey_redis_guard.py samples/hardened_valkey.conf
python cli/valkey_redis_guard.py samples/vulnerable_valkey.conf --json
```

## Run Tests
```bash
python -m unittest discover -v
```

## License
MIT
