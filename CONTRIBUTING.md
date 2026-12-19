# Contributing

Thanks for helping! The most useful contributions, roughly in order:

1. **Catalog entries** (`src/patchscout/catalog.py`): map a product (its
   winget ID and Homebrew cask) to its NVD CPE `vendor:product`. Look at
   the "Not assessed" and `heuristic` rows of your reports for candidates, and
   find the CPE at <https://nvd.nist.gov/products/cpe/search>.
2. **Noise filters** (`DEFAULTS["inventory"]["exclude"]` in `config.py`) for
   entries that are not real applications.
3. **New inventory sources**: Microsoft Store (Appx) packages, Chocolatey,
   winget, Mac App Store, Linux AppImages.
4. **New data sources**: endoflife.date (EOL products), GitHub Security Advisories.

Ground rules:

- Standard library only. Laptops in locked-down environments must be able to run it.
- Python 3.10+.
- Add a unit test with canned API responses (see `tests/fakes.py`); tests must not use the network.

Run the tests with:

```bash
python -m unittest discover -s tests -t . -v
```
