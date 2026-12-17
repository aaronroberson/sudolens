#!/bin/sh
# One-time per clone: use the tracked hooks in .githooks/.
cd "$(git rev-parse --show-toplevel)" && git config core.hooksPath .githooks && echo "hooks enabled"
