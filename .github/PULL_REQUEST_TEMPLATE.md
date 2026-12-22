## Summary
Briefly describe the change and motivation.

## Verification Checklist
- [ ] `PYTHONPATH=src python -B -m unittest discover -s tests -v` passes.
- [ ] `python -B examples/run_demo.py` passes.
- [ ] Zero third-party runtime dependencies introduced in `src/webmcpgate/`.
- [ ] No real host paths, live credentials, or proprietary web sources added.
- [ ] Documentation updated (`README.md` / `README.zh-CN.md` / `CHANGELOG.md`) if CLI flags, rules, or exit codes changed.
