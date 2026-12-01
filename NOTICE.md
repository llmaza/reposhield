# Third-party notices and attribution

RepoShield is MIT-licensed (see `LICENSE`). It bundles one third-party data file. It also uses, but does not vendor, the components below.

## Bundled
| file | source | license |
|---|---|---|
| `src/reposhield/data/words.txt` | `web2` word list (Webster's Second International, 1934) from 4.4BSD / FreeBSD `/usr/share/dict` | public domain (the 1934 copyright has lapsed, per the BSD `share/dict/README`) |

## Benchmark upstream (cloned at build time, not vendored)
| project | version | license | notes |
|---|---|---|---|
| [django-oscar](https://github.com/django-oscar/django-oscar) | commit `a5ed3c9` | BSD-3-Clause, © Tangent Communications PLC and contributors | Generated benchmark repositories keep Oscar's `LICENSE` and `AUTHORS` files unmodified. RepoShield's licence guard never rewrites them. |

## Python dependencies (installed from PyPI)
| package | license | use |
|---|---|---|
| Faker | MIT | synthetic benchmark values, surrogates |
| PyYAML | MIT | config parsing |
| pyahocorasick | BSD-3-Clause | multi-pattern propagation |
| phonenumbers | Apache-2.0 | phone validation and surrogates |
| pytest | MIT | tests (dev extra) |
| matplotlib, pandas, numpy | PSF-based / BSD-3-Clause | figures (analysis extra) |
| presidio-analyzer | MIT | baseline B2 |
| detect-secrets | Apache-2.0 | baseline B2 |
| gitleaks (binary) | MIT | baseline B2, secret scanning |
| gliner | Apache-2.0 | neural PERSON/ORG candidates |
| hud (HUD SDK, `hud==0.6.24`) | MIT | optional; HUD environment in `environments/` |

## Models (downloaded at run time, not distributed)
| model | license |
|---|---|
| `urchade/gliner_multi_pii-v1` | Apache-2.0 |
| `Qwen/Qwen2.5-Coder-7B-Instruct` | Apache-2.0 |

Stored model outputs in `results/agent/` were generated on synthetic prompts. Their license follows the model's license and imposes no extra restriction.

All trademarks belong to their owners. This project is not affiliated with or endorsed by any of the projects, vendors or platforms named here, including HUD.
