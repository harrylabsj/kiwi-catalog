# Contributing

1. Keep changes focused and update the contract lock when wire behavior changes.
2. Run `uv sync --locked --extra api --extra dev`, then `uv run --locked python scripts/verify_contract_lock.py` and `uv run --locked python -m pytest -q` before opening a pull request.
3. Never commit credentials, private host details, local filesystem paths, generated databases, or personal contact information.
4. Do not add mutable GitHub Actions references; workflow actions must remain pinned to full commit SHAs.
5. `git worktree` 用完即删：临时验证放 `/tmp`，长期改代码放 `.worktrees/<branch>`（已忽略），一个 worktree 对应一个 PR。
   每周跑一次 `bash scripts/prune-worktrees.sh`（`--apply` 才真正删除），规则见 kiwi 仓库的 `docs/worktree-lifecycle.md`。
